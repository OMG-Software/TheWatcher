//! `TheWatcherAgent.conf` (port of `agent/config.hpp` and `agent/config.cpp`).
//!
//! The file is KEY=VALUE lines, shared with the C++ agent: either agent must
//! read a file the other wrote and write one the other can read. It holds the
//! CURVE secret key, so it is written atomically and owner-only
//! (see `secure_file`).

use std::collections::HashMap;
use std::fmt::Write as _;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::crypto;
use crate::limits::{
    COLLECTION_INTERVAL_RANGE, HEARTBEAT_INTERVAL_RANGE, PROCESS_LIMIT_RANGE, SettingRange, parse_int_setting,
};
use crate::log_settings::LogSettings;
use crate::secure_file::{self, SecureFileError};

const MAX_CONFIG_FILE_BYTES: u64 = 1024 * 1024;
const MAX_CONFIG_LINE_BYTES: usize = 8 * 1024;
/// Ports the agent derives from a host (`THEWATCHER_SERVER`).
const DATA_PORT: u16 = 5555;
const ENROLLMENT_PORT: u16 = 5556;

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
    /// The enrollment token of the tenant the agent joins (ADR-0021). The
    /// server refuses a new agent without its tenant's token (SEC-05).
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

impl From<SecureFileError> for ConfigError {
    fn from(error: SecureFileError) -> Self {
        Self::Io(error.0)
    }
}

impl AgentConfig {
    /// Applies the non-empty command-line overrides for this process and
    /// remembers the file values they replace (issue #150). Any override also
    /// keeps the file's server key and fingerprint pin: enrollment may learn
    /// another server's key in this process, and that must not be saved next
    /// to the file's own endpoints.
    pub fn apply_cli_overrides(&mut self, server: &str, enrollment: &str, server_key: &str) {
        // The server key pin belongs to the file's server. Any override can
        // make this process enroll with (and learn the key of) a different
        // server, so the file's key and fingerprint are kept for save() too.
        if (!server.is_empty() || !enrollment.is_empty() || !server_key.is_empty())
            && self.file_server_public_key.is_none()
        {
            self.file_server_public_key = Some(self.server_public_key.clone());
            self.file_server_public_key_fingerprint = Some(self.server_public_key_fingerprint.clone());
        }
        if !server.is_empty() {
            self.file_server_address
                .get_or_insert_with(|| self.server_address.clone());
            self.server_address = server.to_string();
        }
        if !enrollment.is_empty() {
            self.file_enrollment_address
                .get_or_insert_with(|| self.enrollment_address.clone());
            self.enrollment_address = enrollment.to_string();
        }
        if !server_key.is_empty() {
            // The file's fingerprint pins the file's key, not this one. Clear
            // the active fingerprint so enrollment checks the reply against
            // the override key alone (and learns the matching fingerprint);
            // the file's value is kept above for save().
            self.server_public_key = server_key.to_string();
            self.server_public_key_fingerprint.clear();
        }
    }

    /// Loads the config at `path`, creating it (new agent id and key pair)
    /// when it does not exist.
    pub fn load_or_create(path: &Path) -> Result<Self, ConfigError> {
        log::debug!("Loading agent config from {}", path.display());
        let exists = path
            .try_exists()
            .map_err(|error| ConfigError::Io(format!("Cannot inspect {}: {error}", path.display())))?;

        if exists {
            log::debug!("Agent config exists");
            let mut cfg = Self {
                config_path: path_string(path),
                ..Self::default()
            };
            apply_key_values(&mut cfg, &read_key_value_file(path)?)?;
            if cfg.agent_id.is_empty() || cfg.agent_public_key.is_empty() || cfg.agent_secret_key.is_empty() {
                log::info!("Agent config is missing identity fields; generating stable identity values");
                if cfg.agent_id.is_empty() {
                    cfg.agent_id = generate_uuid()?;
                }
                cfg.complete_key_pair()?;
                cfg.save(path)?;
            }
            log::debug!(
                "Loaded agent config id={} server={} enrollment={} interval={} heartbeat_interval={} process_limit={}",
                cfg.agent_id,
                cfg.server_address,
                cfg.enrollment_address,
                cfg.collection_interval,
                cfg.heartbeat_interval,
                cfg.process_limit
            );
            return Ok(cfg);
        }

        // First run: generate a new agent identity.
        log::info!("Agent config does not exist; creating a new config with generated identity");
        let mut cfg = Self {
            config_path: path_string(path),
            ..Self::default()
        };
        cfg.assign_new_identity()?;
        cfg.save(path)?;
        log::debug!("Created agent config id={} path={}", cfg.agent_id, path.display());
        Ok(cfg)
    }

    /// For package and installer scripts (`--init-config`): creates the config
    /// at `path` for an agent that reports to `server_host` and returns
    /// `Ok(true)`. The file has a new agent id and CURVE key pair,
    /// `THEWATCHER_SERVER`, and `ENROLLMENT_TOKEN` when `enrollment_token` is
    /// non-empty. An existing file is neither read nor written and gives
    /// `Ok(false)`, so it is safe on every upgrade. `server_host` is a host
    /// name, an IPv4 address or a bracketed IPv6 address; a port or `tcp://`
    /// prefix is accepted and ignored, as for `THEWATCHER_SERVER`.
    ///
    /// Fails with `Invalid` for an empty host or one with whitespace or
    /// control characters, a value that names no host (only a port or a
    /// scheme) or an unbracketed IPv6 address, and with `Io` for a token with
    /// a line break or a path that cannot be inspected or written. Nothing is
    /// written when it fails.
    pub fn create_installed(path: &Path, server_host: &str, enrollment_token: &str) -> Result<bool, ConfigError> {
        // Package scripts run this on every install and upgrade, so an
        // existing file is never read or written: it may hold the server key
        // the agent learned at enrollment. "Not found" is the answer we want;
        // any other error means we cannot tell whether a config is there, and
        // overwriting one would lose the identity.
        match fs::metadata(path) {
            Ok(_) => {
                log::info!("Agent config {} already exists; leaving it unchanged", path.display());
                return Ok(false);
            }
            Err(error) if is_not_found(&error) => {}
            Err(error) => {
                return Err(ConfigError::Io(format!("Cannot inspect {}: {error}", path.display())));
            }
        }

        // The server address is required because an agent that silently
        // defaults to 127.0.0.1 looks configured and monitors nothing.
        // Everything is validated before the file is written.
        let host = trim(server_host);
        if host.is_empty() {
            return Err(ConfigError::Invalid("The server host must not be empty".to_string()));
        }
        // A line break would start a new KEY=VALUE line; a space or control
        // character would make an endpoint ZeroMQ cannot connect to.
        if host.bytes().any(|b| is_c_space(b) || b.is_ascii_control()) {
            return Err(ConfigError::Invalid(
                "The server host must not contain spaces or control characters".to_string(),
            ));
        }
        require_single_line("ENROLLMENT_TOKEN", enrollment_token)?;

        // Fails for an unbracketed IPv6 address (issue #98). A value with only
        // a port or a scheme names no host; THEWATCHER_SERVER would read that
        // as 127.0.0.1, but an installer must not guess.
        let parsed_host = parse_server_host(host)?;
        if parsed_host.is_empty() {
            return Err(ConfigError::Invalid(
                "The server host names no host (only a port or a scheme was given)".to_string(),
            ));
        }

        let mut cfg = Self {
            config_path: path_string(path),
            server_address: endpoint_for_host(parsed_host, DATA_PORT)?,
            enrollment_address: endpoint_for_host(parsed_host, ENROLLMENT_PORT)?,
            enrollment_token: enrollment_token.to_string(),
            ..Self::default()
        };
        cfg.assign_new_identity()?;

        log::info!("Creating agent config {} for a new installation", path.display());
        cfg.save(path)?;
        Ok(true)
    }

    /// Writes the config as KEY=VALUE lines, creating missing parent
    /// directories. The file is replaced atomically through an owner-only
    /// temporary file (it holds the CURVE secret key), so a failed write never
    /// truncates the old config. Fails with `Io` on a value containing CR or LF
    /// (issue #148) or on any write or rename failure (issue #149).
    /// `ALLOW_INSECURE` is written only when `allow_insecure` is set;
    /// `allow_insecure_cli` is never persisted. Fields overridden on the
    /// command line are written with their file values (issue #150).
    /// `ENROLLMENT_TOKEN` is written only when non-empty.
    pub fn save(&self, path: &Path) -> Result<(), ConfigError> {
        log::debug!("Saving agent config to {}", path.display());
        let text = self.render()?;
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)
                .map_err(|error| ConfigError::Io(format!("Cannot create directory {}: {error}", parent.display())))?;
        }
        secure_file::write_private_file_atomic(path, text.as_bytes())?;
        Ok(())
    }

    /// The platform default config path.
    pub fn default_path() -> PathBuf {
        platform_default_path()
    }

    /// The file text, in the key order the C++ agent writes.
    fn render(&self) -> Result<String, ConfigError> {
        // Issue #150: command-line overrides are not persisted.
        let server_address = self.file_server_address.as_ref().unwrap_or(&self.server_address);
        let enrollment_address = self
            .file_enrollment_address
            .as_ref()
            .unwrap_or(&self.enrollment_address);
        let server_key = self.file_server_public_key.as_ref().unwrap_or(&self.server_public_key);
        let fingerprint = self
            .file_server_public_key_fingerprint
            .as_ref()
            .unwrap_or(&self.server_public_key_fingerprint);

        require_single_line("SERVER_ADDRESS", server_address)?;
        require_single_line("ENROLLMENT_ADDRESS", enrollment_address)?;
        require_single_line("SERVER_PUBLIC_KEY", server_key)?;
        require_single_line("SERVER_PUBLIC_KEY_FINGERPRINT", fingerprint)?;
        require_single_line("ENROLLMENT_TOKEN", &self.enrollment_token)?;
        require_single_line("AGENT_ID", &self.agent_id)?;
        require_single_line("AGENT_PUBLIC_KEY", &self.agent_public_key)?;
        require_single_line("AGENT_SECRET_KEY", &self.agent_secret_key)?;

        let mut out = String::new();
        // Informational only: SERVER_ADDRESS is authoritative on load.
        if let Some(host) = server_host_from_endpoint(server_address) {
            let _ = writeln!(out, "THEWATCHER_SERVER={host}");
        }
        let _ = writeln!(out, "SERVER_ADDRESS={server_address}");
        let _ = writeln!(out, "ENROLLMENT_ADDRESS={enrollment_address}");
        let _ = writeln!(out, "SERVER_PUBLIC_KEY={server_key}");
        let _ = writeln!(out, "SERVER_PUBLIC_KEY_FINGERPRINT={fingerprint}");
        if self.allow_insecure {
            out.push_str("ALLOW_INSECURE=1\n");
        }
        if !self.enrollment_token.is_empty() {
            let _ = writeln!(out, "ENROLLMENT_TOKEN={}", self.enrollment_token);
        }
        let _ = writeln!(out, "AGENT_ID={}", self.agent_id);
        let _ = writeln!(out, "AGENT_PUBLIC_KEY={}", self.agent_public_key);
        let _ = writeln!(out, "AGENT_SECRET_KEY={}", self.agent_secret_key);
        let _ = writeln!(out, "COLLECTION_INTERVAL={}", self.collection_interval);
        let _ = writeln!(out, "HEARTBEAT_INTERVAL={}", self.heartbeat_interval);
        let _ = writeln!(out, "PROCESS_LIMIT={}", self.process_limit);
        let _ = writeln!(out, "LOG_LEVEL={}", self.log.level.name());
        let _ = writeln!(out, "LOG_MAX_SIZE_MB={}", self.log.max_size_mib);
        let _ = writeln!(out, "LOG_MAX_FILES={}", self.log.max_files);
        Ok(out)
    }

    /// Gives a new agent its own id and CURVE key pair.
    fn assign_new_identity(&mut self) -> Result<(), ConfigError> {
        let pair = new_key_pair()?;
        self.agent_id = generate_uuid()?;
        self.agent_public_key = pair.public_key_z85;
        self.agent_secret_key = pair.secret_key_z85;
        Ok(())
    }

    /// Fills in whichever CURVE key is missing so that the two still form one
    /// pair (filling it from an unrelated new pair would leave a pair the
    /// server's handshake rejects). The public key is derived from a secret
    /// key that is present. A public key without its secret is useless, so a
    /// missing secret key means a whole new pair. Both keys present are kept
    /// as they are.
    fn complete_key_pair(&mut self) -> Result<(), ConfigError> {
        if self.agent_secret_key.is_empty() {
            if !self.agent_public_key.is_empty() {
                log::warn!("AGENT_SECRET_KEY is missing; replacing AGENT_PUBLIC_KEY with a new key pair");
            }
            let pair = new_key_pair()?;
            self.agent_public_key = pair.public_key_z85;
            self.agent_secret_key = pair.secret_key_z85;
        } else if self.agent_public_key.is_empty() {
            let secret = crypto::z85_decode(&self.agent_secret_key).map_err(|error| {
                ConfigError::Invalid(format!(
                    "AGENT_SECRET_KEY is not a CURVE key, so AGENT_PUBLIC_KEY cannot be derived from it: {error}"
                ))
            })?;
            self.agent_public_key = crypto::z85_encode(&crypto::public_key_for_secret(&secret));
        }
        Ok(())
    }
}

fn path_string(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

fn new_key_pair() -> Result<crypto::CurveKeyPair, ConfigError> {
    crypto::generate_curve_keypair().map_err(|error| ConfigError::Io(error.to_string()))
}

/// A random (version 4) UUID in the 8-4-4-4-12 lowercase hex form.
fn generate_uuid() -> Result<String, ConfigError> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).map_err(|error| {
        ConfigError::Io(format!(
            "The operating system's random number generator failed: {error}"
        ))
    })?;
    b[6] = (b[6] & 0x0f) | 0x40; // version 4
    b[8] = (b[8] & 0x3f) | 0x80; // variant 2
    Ok(format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    ))
}

/// C `isspace`: space, \t, \n, \v, \f, \r. (`u8::is_ascii_whitespace` leaves out \v.)
fn is_c_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

/// Removes leading and trailing `isspace` characters (what the C++ agent's
/// `trim` does; `str::trim` would also remove Unicode spaces).
fn trim(value: &str) -> &str {
    value.trim_matches(|c: char| c.is_ascii() && is_c_space(c as u8))
}

/// A missing path, or one below a file (libstdc++ reports ENOTDIR as not found).
fn is_not_found(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
    )
}

fn read_key_value_file(path: &Path) -> Result<HashMap<String, String>, ConfigError> {
    let text = read_config_text(path)?;
    let mut values = HashMap::new();
    for line in text.split('\n') {
        if line.len() > MAX_CONFIG_LINE_BYTES {
            return Err(ConfigError::Io(format!("Config line is too long: {}", path.display())));
        }
        let line = trim(line);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        values.insert(trim(key).to_string(), trim(value).to_string());
    }
    Ok(values)
}

/// The text of the config file at `path`, for the agent's and the server's
/// loaders. A file over 1 MiB, or one that cannot be read, is `Io`; a file
/// that is not UTF-8 is `Invalid`, naming the file. It is refused rather than
/// read with its bad bytes replaced: a replaced byte in a path names a
/// different file (a new, empty database), and in a password a different one.
pub fn read_config_text(path: &Path) -> Result<String, ConfigError> {
    let too_large = || ConfigError::Io(format!("Config file is too large: {}", path.display()));
    let file = fs::File::open(path).map_err(|_| ConfigError::Io(format!("Cannot open {}", path.display())))?;
    if file.metadata().is_ok_and(|m| m.len() > MAX_CONFIG_FILE_BYTES) {
        return Err(too_large());
    }
    // Read one byte past the limit so a file that grows (or reports no size) is caught too.
    let mut bytes = Vec::new();
    file.take(MAX_CONFIG_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| ConfigError::Io(format!("Cannot read {}: {error}", path.display())))?;
    if bytes.len() as u64 > MAX_CONFIG_FILE_BYTES {
        return Err(too_large());
    }
    String::from_utf8(bytes).map_err(|error| {
        ConfigError::Invalid(format!(
            "{} is not valid UTF-8 (byte {} of the file): save it as UTF-8",
            path.display(),
            error.utf8_error().valid_up_to() + 1
        ))
    })
}

/// Extracts the host from "host", "host:port", "tcp://host:port" or the IPv6
/// forms "[addr]" / "[addr]:port". The result keeps the brackets so it can be
/// put straight back into an endpoint. An unbracketed IPv6 address is
/// ambiguous with host:port and is rejected (issue #98). The result is empty
/// when the value names no host (":5555", "tcp://").
fn parse_server_host(value: &str) -> Result<&str, ConfigError> {
    let mut host = trim(value);
    host = host.strip_prefix("tcp://").unwrap_or(host);

    if host.starts_with('[') {
        let Some(close) = host.find(']') else {
            return Err(ConfigError::Invalid(format!(
                "Unterminated '[' in server address: {value}"
            )));
        };
        let rest = &host[close + 1..];
        let port_ok = rest.is_empty()
            || (rest.len() > 1 && rest.starts_with(':') && rest[1..].bytes().all(|b| b.is_ascii_digit()));
        if close == 1 || !port_ok {
            return Err(ConfigError::Invalid(format!(
                "Invalid bracketed IPv6 server address: {value}"
            )));
        }
        return Ok(&host[..=close]);
    }

    match host.matches(':').count() {
        0 => Ok(host),
        1 => Ok(host.split(':').next().unwrap_or_default()),
        _ => Err(ConfigError::Invalid(format!(
            "IPv6 server addresses must be written in brackets, e.g. [::1]:5555: {value}"
        ))),
    }
}

/// `parse_server_host` with the long-standing THEWATCHER_SERVER rule: a value
/// that names no host means this machine. The installer does not use it,
/// because an agent pointed at 127.0.0.1 by accident looks configured and
/// monitors nothing (`create_installed`).
fn host_from_server_value(value: &str) -> Result<&str, ConfigError> {
    let host = parse_server_host(value)?;
    Ok(if host.is_empty() { "127.0.0.1" } else { host })
}

fn endpoint_for_host(host: &str, port: u16) -> Result<String, ConfigError> {
    Ok(format!("tcp://{}:{port}", host_from_server_value(host)?))
}

/// Value for the informational THEWATCHER_SERVER line, or `None` when the
/// endpoint has no host that can be read back (the line is then omitted).
fn server_host_from_endpoint(endpoint: &str) -> Option<&str> {
    host_from_server_value(endpoint).ok()
}

/// Fails if `value` contains CR or LF, which would let it start a new
/// KEY=VALUE line in the file (issue #148).
fn require_single_line(name: &str, value: &str) -> Result<(), ConfigError> {
    if value.contains(['\r', '\n']) {
        return Err(ConfigError::Io(format!(
            "Refusing to save config: {name} contains a line break"
        )));
    }
    Ok(())
}

fn int_setting(key: &str, text: &str, range: SettingRange) -> Result<i32, ConfigError> {
    parse_int_setting(key, text, range).map_err(ConfigError::Invalid)
}

/// Copies recognised KEY=VALUE entries onto `cfg`; absent keys keep their
/// defaults. `ALLOW_INSECURE` is true only for "1", "true" or "yes" (SEC-08).
/// Fails naming the key if a numeric value is not an integer or is outside its
/// range (issue #88). Keys are applied in a fixed order, so the first failure
/// is the same one the C++ agent reports.
fn apply_key_values(cfg: &mut AgentConfig, values: &HashMap<String, String>) -> Result<(), ConfigError> {
    if let Some(host) = values.get("THEWATCHER_SERVER") {
        cfg.server_address = endpoint_for_host(host, DATA_PORT)?;
        cfg.enrollment_address = endpoint_for_host(host, ENROLLMENT_PORT)?;
    }
    let text = |key: &str| values.get(key).cloned();
    if let Some(value) = text("SERVER_ADDRESS") {
        cfg.server_address = value;
    }
    if let Some(value) = text("ENROLLMENT_ADDRESS") {
        cfg.enrollment_address = value;
    }
    if let Some(value) = text("SERVER_PUBLIC_KEY") {
        cfg.server_public_key = value;
    }
    if let Some(value) = text("SERVER_PUBLIC_KEY_FINGERPRINT") {
        cfg.server_public_key_fingerprint = value;
    }
    if let Some(value) = values.get("ALLOW_INSECURE") {
        cfg.allow_insecure = matches!(value.as_str(), "1" | "true" | "yes");
    }
    if let Some(value) = text("ENROLLMENT_TOKEN") {
        cfg.enrollment_token = value;
    }
    if let Some(value) = text("AGENT_ID") {
        cfg.agent_id = value;
    }
    if let Some(value) = text("AGENT_PUBLIC_KEY") {
        cfg.agent_public_key = value;
    }
    if let Some(value) = text("AGENT_SECRET_KEY") {
        cfg.agent_secret_key = value;
    }
    if let Some(value) = values.get("COLLECTION_INTERVAL") {
        cfg.collection_interval = int_setting("COLLECTION_INTERVAL", value, COLLECTION_INTERVAL_RANGE)?;
    }
    if let Some(value) = values.get("HEARTBEAT_INTERVAL") {
        cfg.heartbeat_interval = int_setting("HEARTBEAT_INTERVAL", value, HEARTBEAT_INTERVAL_RANGE)?;
    }
    if let Some(value) = values.get("PROCESS_LIMIT") {
        cfg.process_limit = int_setting("PROCESS_LIMIT", value, PROCESS_LIMIT_RANGE)?;
    }
    let log_error = |error: crate::log_settings::LogSettingsError| ConfigError::Invalid(error.0);
    if let Some(value) = values.get("LOG_LEVEL") {
        cfg.log.set_level(value).map_err(log_error)?;
    }
    if let Some(value) = values.get("LOG_MAX_SIZE_MB") {
        cfg.log.set_max_size_mib(value).map_err(log_error)?;
    }
    if let Some(value) = values.get("LOG_MAX_FILES") {
        cfg.log.set_max_files(value).map_err(log_error)?;
    }
    Ok(())
}

/// Windows: `%APPDATA%\TheWatcher\TheWatcherAgent.conf` (the foreground
/// user's roaming profile; services pass `--config`).
#[cfg(windows)]
fn platform_default_path() -> PathBuf {
    use windows_sys::Win32::Foundation::MAX_PATH;
    use windows_sys::Win32::UI::Shell::{CSIDL_APPDATA, SHGetFolderPathW};

    let mut buffer = [0u16; MAX_PATH as usize];
    // SAFETY: the buffer is MAX_PATH wide characters, which is what
    // SHGetFolderPathW writes at most; the window and token handles are
    // optional (null).
    let result = unsafe {
        SHGetFolderPathW(
            std::ptr::null_mut(),
            CSIDL_APPDATA as i32,
            std::ptr::null_mut(),
            0,
            buffer.as_mut_ptr(),
        )
    };
    let app_data = if result >= 0 {
        let len = buffer.iter().position(|&c| c == 0).unwrap_or(buffer.len());
        PathBuf::from(<std::ffi::OsString as std::os::windows::ffi::OsStringExt>::from_wide(
            &buffer[..len],
        ))
    } else {
        // The C++ agent reads an uninitialised buffer here; the environment
        // is the same folder for an interactive user.
        std::env::var_os("APPDATA").map(PathBuf::from).unwrap_or_default()
    };
    app_data.join("TheWatcher").join("TheWatcherAgent.conf")
}

/// Linux: `~/.config/thewatcher/TheWatcherAgent.conf`, with the home
/// directory from `$HOME`, else from the password database, else `/tmp`.
#[cfg(unix)]
fn platform_default_path() -> PathBuf {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .or_else(home_from_password_database)
        .unwrap_or_else(|| PathBuf::from("/tmp"));
    path_under_home(&home)
}

#[cfg(unix)]
fn path_under_home(home: &Path) -> PathBuf {
    home.join(".config").join("thewatcher").join("TheWatcherAgent.conf")
}

/// The current user's home directory from the password database.
#[cfg(unix)]
fn home_from_password_database() -> Option<PathBuf> {
    use std::ffi::CStr;
    use std::os::unix::ffi::OsStrExt;

    let mut passwd = std::mem::MaybeUninit::<libc::passwd>::uninit();
    let mut buffer = vec![0 as libc::c_char; 4096];
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: `passwd`, `buffer` and `result` are valid for the sizes passed,
    // and getpwuid_r only writes within them.
    let status = unsafe {
        libc::getpwuid_r(
            libc::getuid(),
            passwd.as_mut_ptr(),
            buffer.as_mut_ptr(),
            buffer.len(),
            &mut result,
        )
    };
    if status != 0 || result.is_null() {
        return None;
    }
    // SAFETY: getpwuid_r succeeded, so `passwd` is initialised.
    let dir = unsafe { (*passwd.as_ptr()).pw_dir };
    if dir.is_null() {
        return None;
    }
    // SAFETY: `pw_dir` points at a NUL-terminated string inside `buffer`,
    // which is still alive.
    let bytes = unsafe { CStr::from_ptr(dir) }.to_bytes();
    Some(PathBuf::from(std::ffi::OsStr::from_bytes(bytes)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host(value: &str) -> String {
        parse_server_host(value).expect(value).to_string()
    }

    #[test]
    fn given_server_values_when_the_host_is_parsed_then_ports_and_schemes_are_dropped_and_brackets_kept() {
        assert_eq!(host("monitor"), "monitor");
        assert_eq!(host("monitor:5555"), "monitor");
        assert_eq!(host("tcp://monitor:5555"), "monitor");
        assert_eq!(host("tcp://monitor:5555/ignored"), "monitor");
        assert_eq!(host("[::1]"), "[::1]");
        assert_eq!(host("tcp://[2001:db8::1]:5555"), "[2001:db8::1]");
        assert_eq!(host(" \t[::1]:1 "), "[::1]");
    }

    #[test]
    fn given_values_naming_no_host_when_parsed_then_the_host_is_empty() {
        for value in ["", ":5555", "tcp://", "tcp://:5555", "   "] {
            assert_eq!(host(value), "", "{value:?}");
        }
    }

    #[test]
    fn given_invalid_values_when_parsed_then_the_message_quotes_the_value() {
        let unterminated = parse_server_host("[::1").expect_err("unterminated");
        assert_eq!(unterminated.to_string(), "Unterminated '[' in server address: [::1");
        let junk = parse_server_host("[::1]x").expect_err("junk");
        assert_eq!(junk.to_string(), "Invalid bracketed IPv6 server address: [::1]x");
        let bare = parse_server_host("::1").expect_err("bare");
        assert_eq!(
            bare.to_string(),
            "IPv6 server addresses must be written in brackets, e.g. [::1]:5555: ::1"
        );
    }

    #[test]
    fn given_a_non_ascii_space_when_trimmed_then_it_is_kept_like_the_c_locale_isspace() {
        assert_eq!(trim("\u{a0}x\u{a0}"), "\u{a0}x\u{a0}");
        assert_eq!(trim("\x0b x \x0c"), "x");
    }

    #[cfg(unix)]
    #[test]
    fn given_a_home_when_the_default_path_is_built_then_it_is_under_dot_config_thewatcher() {
        assert_eq!(
            path_under_home(Path::new("/home/ann")),
            Path::new("/home/ann/.config/thewatcher/TheWatcherAgent.conf")
        );
    }
}
