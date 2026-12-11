//! `TheWatcherServer.conf` (port of `server/config.hpp` and `server/config.cpp`).
//!
//! The file is KEY=VALUE lines, shared with the C++ server: either server must
//! read a file the other wrote. It holds the CURVE secret key and possibly the
//! PostgreSQL DSN, so it is written atomically and owner-only (see
//! `thewatcher::secure_file`) into a private directory ([`private_directory`]).
//!
//! The C++ code throws `std::invalid_argument` for a bad value and
//! `std::runtime_error` for a file that cannot be read or written; here those
//! are [`ConfigError::Invalid`] and [`ConfigError::Io`], with the same
//! messages.

pub mod private_directory;

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::{Component, Path, PathBuf};

pub use thewatcher::config::ConfigError;
use thewatcher::config::read_config_text;
use thewatcher::crypto;
use thewatcher::log_settings::LogSettings;
use thewatcher::secure_file;

pub use private_directory::ensure_private_directory;

const MAX_CONFIG_LINE_BYTES: usize = 8 * 1024;

/// Keys an earlier release read and this one does not, each with what took
/// its place. A config that still sets one loads, with a warning that says
/// so, and nothing of its value is kept.
const RETIRED_KEYS: [(&str, &str); 1] = [(
    "ENROLLMENT_TOKEN",
    "each tenant has its own enrollment token in the database now (ADR-0021): an admin sees it on the dashboard's \
     Agents page, and `TheWatcherServer --print-enrollment-token` prints the global tenant's. Remove the line",
)];
/// `OFFLINE_AFTER_SECONDS` may be at most a week.
const MAX_OFFLINE_AFTER_SECONDS: i32 = 7 * 24 * 60 * 60;

/// The server's settings.
#[derive(Clone, PartialEq)]
pub struct ServerConfig {
    pub bind_address: String,
    pub enrollment_address: String,
    pub api_host: String,
    pub api_port: i32,
    pub db_path: String,
    /// "sqlite" or "postgres".
    pub db_type: String,
    /// Only used when `db_type` is "postgres".
    pub postgres_dsn: String,
    pub offline_after_seconds: i32,

    /// CURVE key pair (z85-encoded). Empty = disable encryption.
    pub server_public_key: String,
    pub server_secret_key: String,

    /// Reverse-proxy addresses whose X-Forwarded-For / X-Real-IP headers the
    /// API trusts for login throttling. Empty = trust none.
    /// Config key TRUSTED_PROXIES (comma-separated).
    pub trusted_proxies: Vec<String>,

    /// Log file level and rotation. Config keys LOG_LEVEL, LOG_MAX_SIZE_MB and
    /// LOG_MAX_FILES; an invalid value makes `load_or_create` fail with
    /// [`ConfigError::Invalid`].
    pub log: LogSettings,

    /// Keys found in the loaded file that this release does not recognise
    /// (usually typos). Set by `load_or_create`, which also logs a warning for
    /// each; they are not an error so a config written by a newer release
    /// still loads after a downgrade. Never written by `save`.
    pub unknown_keys: Vec<String>,

    /// Keys found in the loaded file that an earlier release read and this
    /// one ignores, such as ENROLLMENT_TOKEN (ADR-0021). Set by
    /// `load_or_create`, which logs a warning for each saying what replaced
    /// it. Their values are not kept, and `save` never writes them.
    pub retired_keys: Vec<String>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind_address: "tcp://*:5555".to_string(),
            enrollment_address: "tcp://*:5556".to_string(),
            api_host: "0.0.0.0".to_string(),
            api_port: 8080,
            db_path: "thewatcher.db".to_string(),
            db_type: "sqlite".to_string(),
            postgres_dsn: String::new(),
            offline_after_seconds: 60,
            server_public_key: String::new(),
            server_secret_key: String::new(),
            trusted_proxies: Vec::new(),
            log: LogSettings::default(),
            unknown_keys: Vec::new(),
            retired_keys: Vec::new(),
        }
    }
}

// The secret key, the enrollment token and the DSN (it may hold a password)
// must never reach a log.
impl std::fmt::Debug for ServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let redacted = |value: &str| if value.is_empty() { "" } else { "<redacted>" };
        f.debug_struct("ServerConfig")
            .field("bind_address", &self.bind_address)
            .field("enrollment_address", &self.enrollment_address)
            .field("api_host", &self.api_host)
            .field("api_port", &self.api_port)
            .field("db_path", &self.db_path)
            .field("db_type", &self.db_type)
            .field("postgres_dsn", &redacted(&self.postgres_dsn))
            .field("offline_after_seconds", &self.offline_after_seconds)
            .field("server_public_key", &self.server_public_key)
            .field("server_secret_key", &redacted(&self.server_secret_key))
            .field("trusted_proxies", &self.trusted_proxies)
            .field("log", &self.log)
            .field("unknown_keys", &self.unknown_keys)
            .field("retired_keys", &self.retired_keys)
            .finish()
    }
}

/// C `isspace`: space, \t, \n, \v, \f, \r. (`u8::is_ascii_whitespace` leaves out \v.)
fn is_c_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

/// Removes leading and trailing `isspace` characters (what the C++ `trim`
/// does; `str::trim` would also remove Unicode spaces).
fn trim(value: &str) -> &str {
    value.trim_matches(|c: char| c.is_ascii() && is_c_space(c as u8))
}

/// Comma-separated list: entries are trimmed and empty entries are skipped.
fn split_csv(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(trim)
        .filter(|entry| !entry.is_empty())
        .map(str::to_string)
        .collect()
}

/// One KEY=VALUE line: trimmed key and value plus its 1-based line number,
/// so a validation error can point at the line to fix.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ConfigEntry {
    key: String,
    value: String,
    line: usize,
}

/// Parses KEY=VALUE lines in file order. Keys and values are trimmed; blank
/// lines, '#' comments and lines without '=' are skipped. Fails with `Io` if
/// the file is over 1 MiB, a line is over 8 KiB, or it cannot be opened.
fn read_key_value_file(path: &Path) -> Result<Vec<ConfigEntry>, ConfigError> {
    let text = read_config_text(path)?;
    let mut entries = Vec::new();
    let mut lines = text.split('\n').collect::<Vec<_>>();
    // The text after the last newline is not a line (getline reads nothing there).
    if lines.last().is_some_and(|last| last.is_empty()) {
        lines.pop();
    }
    for (index, line) in lines.into_iter().enumerate() {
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
        entries.push(ConfigEntry {
            key: trim(key).to_string(),
            value: trim(value).to_string(),
            line: index + 1,
        });
    }
    Ok(entries)
}

/// Error shared by every per-key validation: "KEY: reason (line N)".
fn entry_error(entry: &ConfigEntry, reason: &str) -> ConfigError {
    ConfigError::Invalid(format!("{}: {reason} (line {})", entry.key, entry.line))
}

/// Parses `entry.value` as a base-10 integer in [min, max], as
/// `std::from_chars` into a `long long` does: a leading '-' is allowed and a
/// '+' is not. Rejects empty input and trailing characters ("not a number")
/// and out-of-range values, naming key and line.
fn parse_int_entry(entry: &ConfigEntry, min: i32, max: i32) -> Result<i32, ConfigError> {
    let out_of_range = || entry_error(entry, &format!("must be between {min} and {max}"));
    let text = entry.value.as_str();
    let digits_start = usize::from(text.starts_with('-'));
    let digits_end = digits_start + text[digits_start..].bytes().take_while(u8::is_ascii_digit).count();
    if digits_end == digits_start {
        return Err(entry_error(entry, "not a number"));
    }
    // A number too large for any integer is out of range, even with text after it.
    let Ok(parsed) = text[..digits_end].parse::<i64>() else {
        return Err(out_of_range());
    };
    if digits_end != text.len() {
        return Err(entry_error(entry, "not a number"));
    }
    if parsed < i64::from(min) || parsed > i64::from(max) {
        return Err(out_of_range());
    }
    Ok(parsed as i32)
}

/// A z85 CURVE key is exactly 40 characters from the z85 alphabet.
fn is_z85_key(key: &str) -> bool {
    key.len() == thewatcher::crypto::Z85_KEY_LEN && key.bytes().all(|b| thewatcher::crypto::Z85_ALPHABET.contains(&b))
}

/// True when `public_z85` is the public half of `secret_z85` (Curve25519
/// base-point multiplication). A secret that is the right length and alphabet
/// but overflows z85 decoding fails like the C++ `z85_decode` (a
/// `std::runtime_error`).
fn keypair_matches(public_z85: &str, secret_z85: &str) -> Result<bool, ConfigError> {
    let secret = crypto::z85_decode(secret_z85).map_err(|error| ConfigError::Io(error.to_string()))?;
    Ok(crypto::z85_encode(&crypto::public_key_for_secret(&secret)) == public_z85)
}

/// Copies recognised keys onto `cfg` and validates them. Absent keys keep their
/// defaults; the last occurrence of a repeated key wins. Unknown keys are
/// recorded in `cfg.unknown_keys` and logged, not rejected: a config written
/// by a newer release must still load after a downgrade. Fails with `Invalid`
/// naming the key and line for a bad value, or the keys involved for an
/// inconsistent combination.
fn apply_key_value(cfg: &mut ServerConfig, entries: &[ConfigEntry]) -> Result<(), ConfigError> {
    // Copies of the key lines, kept for error messages.
    let mut public_key_entry = ConfigEntry {
        key: "SERVER_PUBLIC_KEY".to_string(),
        value: String::new(),
        line: 0,
    };
    let mut secret_key_entry = ConfigEntry {
        key: "SERVER_SECRET_KEY".to_string(),
        value: String::new(),
        line: 0,
    };

    // The last occurrence of a key wins, so only that one is validated: an invalid
    // value that a later line overrides is ignored, and errors name the final line.
    let mut last_index: BTreeMap<&str, usize> = BTreeMap::new();
    for (index, entry) in entries.iter().enumerate() {
        last_index.insert(entry.key.as_str(), index);
    }

    for (index, entry) in entries.iter().enumerate() {
        let key = entry.key.as_str();
        if last_index.get(key) != Some(&index) {
            continue;
        }
        if let Some((_, replacement)) = RETIRED_KEYS.iter().find(|(retired, _)| *retired == key) {
            // Only the last line of a key gets here, so this warns once.
            cfg.retired_keys.push(key.to_string());
            log::warn!("Ignoring server config key {key} (line {}): {replacement}", entry.line);
            continue;
        }
        match key {
            "BIND_ADDRESS" => cfg.bind_address = entry.value.clone(),
            "ENROLLMENT_ADDRESS" => cfg.enrollment_address = entry.value.clone(),
            "API_HOST" => cfg.api_host = entry.value.clone(),
            "API_PORT" => cfg.api_port = parse_int_entry(entry, 1, 65535)?,
            "DB_PATH" => cfg.db_path = entry.value.clone(),
            "DB_TYPE" => {
                if entry.value != "sqlite" && entry.value != "postgres" {
                    return Err(entry_error(entry, "must be 'sqlite' or 'postgres'"));
                }
                cfg.db_type = entry.value.clone();
            }
            "POSTGRES_DSN" => cfg.postgres_dsn = entry.value.clone(),
            // 0 is the documented way to turn offline detection off.
            "OFFLINE_AFTER_SECONDS" => {
                cfg.offline_after_seconds = parse_int_entry(entry, 0, MAX_OFFLINE_AFTER_SECONDS)?
            }
            "SERVER_PUBLIC_KEY" => {
                cfg.server_public_key = entry.value.clone();
                public_key_entry = entry.clone();
            }
            "SERVER_SECRET_KEY" => {
                cfg.server_secret_key = entry.value.clone();
                secret_key_entry = entry.clone();
            }
            "TRUSTED_PROXIES" => cfg.trusted_proxies = split_csv(&entry.value),
            "LOG_LEVEL" | "LOG_MAX_SIZE_MB" | "LOG_MAX_FILES" => {
                // The setters validate; name the key and line like the others.
                let result = match key {
                    "LOG_LEVEL" => cfg.log.set_level(&entry.value),
                    "LOG_MAX_SIZE_MB" => cfg.log.set_max_size_mib(&entry.value),
                    _ => cfg.log.set_max_files(&entry.value),
                };
                result.map_err(|error| entry_error(entry, &error.0))?;
            }
            _ => {
                if !cfg.unknown_keys.iter().any(|known| known == key) {
                    cfg.unknown_keys.push(key.to_string());
                    log::warn!(
                        "Ignoring unknown server config key {key} (line {}); check it for a typo",
                        entry.line
                    );
                }
            }
        }
    }

    if cfg.db_type == "postgres" && cfg.postgres_dsn.is_empty() {
        return Err(ConfigError::Invalid(
            "POSTGRES_DSN: required when DB_TYPE=postgres".to_string(),
        ));
    }

    // Both keys empty means CURVE is off; one without the other would
    // silently run without encryption.
    if cfg.server_public_key.is_empty() != cfg.server_secret_key.is_empty() {
        return Err(ConfigError::Invalid(
            "SERVER_PUBLIC_KEY and SERVER_SECRET_KEY must be set together".to_string(),
        ));
    }
    if !cfg.server_public_key.is_empty() {
        if !is_z85_key(&cfg.server_public_key) {
            return Err(entry_error(&public_key_entry, "must be a 40 character z85 key"));
        }
        if !is_z85_key(&cfg.server_secret_key) {
            return Err(entry_error(&secret_key_entry, "must be a 40 character z85 key"));
        }
        if !keypair_matches(&cfg.server_public_key, &cfg.server_secret_key)? {
            return Err(ConfigError::Invalid(
                "SERVER_PUBLIC_KEY does not match SERVER_SECRET_KEY".to_string(),
            ));
        }
    }
    if cfg.offline_after_seconds == 0 {
        log::warn!("OFFLINE_AFTER_SECONDS=0: offline detection is disabled; dead agents stay marked connected");
    }
    Ok(())
}

/// What `std::filesystem::path::lexically_normal` does: removes "." and
/// resolves ".." against the component before it, without touching the file
/// system. An empty result is ".".
pub fn lexically_normal(path: &Path) -> PathBuf {
    let mut normal: Vec<Component<'_>> = Vec::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => match normal.last() {
                Some(Component::Normal(_)) => {
                    normal.pop();
                }
                // ".." above the root stays at the root.
                Some(Component::RootDir | Component::Prefix(_)) => {}
                _ => normal.push(component),
            },
            other => normal.push(other),
        }
    }
    if normal.is_empty() {
        return PathBuf::from(".");
    }
    normal.into_iter().collect()
}

/// Returns a normalised, absolute sqlite path. An empty `db_path` means
/// "thewatcher.db". A relative path is anchored at the config file's
/// directory, itself anchored at the current directory when the config path
/// is relative. The result is always absolute because a new config saves it
/// and the next start resolves the saved value again: a relative base such
/// as `conf/` would then give `conf/conf/thewatcher.db`.
fn resolve_sqlite_db_path(config_path: &Path, db_path: &str) -> Result<String, ConfigError> {
    let raw = if db_path.is_empty() {
        PathBuf::from("thewatcher.db")
    } else {
        PathBuf::from(db_path)
    };
    if raw.is_absolute() {
        return Ok(lexically_normal(&raw).to_string_lossy().into_owned());
    }
    let current_dir = || {
        std::env::current_dir()
            .map_err(|error| ConfigError::Io(format!("Cannot determine the current directory: {error}")))
    };
    let base = match config_path.parent().filter(|parent| !parent.as_os_str().is_empty()) {
        Some(parent) if parent.is_absolute() => parent.to_path_buf(),
        Some(parent) => current_dir()?.join(parent),
        None => current_dir()?,
    };
    Ok(lexically_normal(&base.join(raw)).to_string_lossy().into_owned())
}

/// Rewrites `cfg.db_path` to its resolved form when `db_type` is "sqlite".
/// Other database types are left unchanged.
fn resolve_runtime_paths(cfg: &mut ServerConfig, config_path: &Path) -> Result<(), ConfigError> {
    if cfg.db_type == "sqlite" {
        cfg.db_path = resolve_sqlite_db_path(config_path, &cfg.db_path)?;
    }
    Ok(())
}

/// A default config for `config_path` with a freshly generated CURVE key pair.
/// A config without a key pair would run the agent data port unencrypted, so
/// every config this program creates goes through here.
fn new_config_with_keys(config_path: &Path) -> Result<ServerConfig, ConfigError> {
    let mut cfg = ServerConfig::default();
    let pair = crypto::generate_curve_keypair().map_err(|error| ConfigError::Io(error.to_string()))?;
    cfg.server_public_key = pair.public_key_z85;
    cfg.server_secret_key = pair.secret_key_z85;
    resolve_runtime_paths(&mut cfg, config_path)?;
    Ok(cfg)
}

/// `preferred` when that file exists, else `legacy` when only it exists, else
/// `preferred`. Fails with `Io` when `preferred` cannot be inspected: the
/// legacy file is used only once the preferred one is known to be absent.
pub fn existing_path_or_legacy(preferred: &Path, legacy: &Path) -> Result<PathBuf, ConfigError> {
    let preferred_exists = preferred.try_exists().map_err(|error| {
        ConfigError::Io(format!(
            "Cannot inspect {}: {error}; pass --config <path>",
            preferred.display()
        ))
    })?;
    if preferred_exists {
        return Ok(preferred.to_path_buf());
    }
    // A legacy file that cannot be inspected is treated as absent.
    if legacy.try_exists().unwrap_or(false) {
        return Ok(legacy.to_path_buf());
    }
    Ok(preferred.to_path_buf())
}

/// A missing path, or one below a file (libstdc++ reports ENOTDIR as not found).
/// Whether a SQLite database is at `path`, for `--init-config`: a regular file
/// with something in it. Nothing there, or an empty file, is a new database
/// (SQLite makes one in an empty file). Anything else, such as a directory,
/// can hold none and is `Invalid`; `Io` when the path cannot be inspected.
pub fn sqlite_database_exists(path: &Path) -> Result<bool, ConfigError> {
    match fs::metadata(path) {
        Ok(metadata) if metadata.is_file() => Ok(metadata.len() > 0),
        Ok(_) => Err(ConfigError::Invalid(format!(
            "The database path {} exists but is not a regular file",
            path.display()
        ))),
        Err(error) if is_not_found(&error) => Ok(false),
        Err(error) => Err(ConfigError::Io(format!("Cannot inspect {}: {error}", path.display()))),
    }
}

fn is_not_found(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
    )
}

impl ServerConfig {
    /// The platform default config path: Linux
    /// `/etc/thewatcher/TheWatcherServer.conf`; Windows
    /// `<common application data>\TheWatcher\TheWatcherServer.conf`.
    ///
    /// Fails with `Io` on Windows when the common application data folder
    /// cannot be determined (it never guesses a location).
    pub fn default_path() -> Result<PathBuf, ConfigError> {
        platform_default_path()
    }

    /// Loads the KEY=VALUE config at `path`, or creates it with a new CURVE key
    /// pair when missing. A relative sqlite DB_PATH resolves against the config
    /// directory. Fails with `Io` if the file is over 1 MiB, a line is over
    /// 8 KiB, or the file cannot be read or written. Fails with `Invalid` for a
    /// bad value: "API_PORT: not a number (line 3)", a port outside 1-65535,
    /// OFFLINE_AFTER_SECONDS outside 0-604800 (0 disables offline detection), a
    /// DB_TYPE other than sqlite/postgres, postgres without POSTGRES_DSN, or a
    /// CURVE key pair that is half set, malformed or mismatched. Unknown keys
    /// only warn (see `unknown_keys`). SEC-15: warns when group or others can
    /// read an existing file (Linux).
    pub fn load_or_create(path: &Path) -> Result<Self, ConfigError> {
        log::debug!("Loading server config from {}", path.display());
        let exists = path
            .try_exists()
            .map_err(|error| ConfigError::Io(format!("Cannot inspect {}: {error}", path.display())))?;
        if exists {
            log::debug!("Server config exists; loading KEY=VALUE");
            return Self::load(path);
        }

        log::info!("Server config does not exist; creating a new config with generated CURVE keys");
        let cfg = new_config_with_keys(path)?;

        // save() creates (and, on POSIX, owner-restricts) any missing parent directory.
        cfg.save(path)?;
        Ok(cfg)
    }

    /// What the store opens: the PostgreSQL DSN when DB_TYPE is postgres,
    /// otherwise the SQLite DB_PATH.
    pub fn database_target(&self) -> &str {
        if self.db_type == "postgres" {
            &self.postgres_dsn
        } else {
            &self.db_path
        }
    }

    /// Loads the existing KEY=VALUE config at `path`, as `load_or_create` does,
    /// and never creates one: a missing file fails with `Io`. For commands
    /// that read an installed server's settings (`--print-enrollment-token`).
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let mut cfg = Self::default();
        apply_key_value(&mut cfg, &read_key_value_file(path)?)?;
        resolve_runtime_paths(&mut cfg, path)?;
        warn_if_readable_by_others(path);
        log::debug!(
            "Loaded server config bind={} enrollment={} api={}:{} db_type={} db_path={} offline_after={}",
            cfg.bind_address,
            cfg.enrollment_address,
            cfg.api_host,
            cfg.api_port,
            cfg.db_type,
            cfg.db_path,
            cfg.offline_after_seconds
        );
        Ok(cfg)
    }

    /// For package and installer scripts (`--init-config`): creates the config
    /// at `path` when it does not exist and returns `Ok(true)`. It has the
    /// generated CURVE key pair and API_HOST=127.0.0.1 (the HTTP API is plain
    /// HTTP); enrollment tokens are in the database (ADR-0021). An existing file is neither read
    /// nor written and the function returns `Ok(false)`, so it is safe on
    /// every upgrade. A non-empty `database_path` becomes DB_PATH instead of
    /// the default beside the config; it must be absolute, on one line and not
    /// name a directory (`Invalid` otherwise, and nothing is written). Fails with `Io` when the
    /// path cannot be inspected or written.
    pub fn create_installed_default(path: &Path, database_path: &str) -> Result<bool, ConfigError> {
        Self::create_installed_default_with(path, database_path, |_| Ok(()))
    }

    /// [`Self::create_installed_default`], calling `before_save` with the new
    /// config once it is complete and before it is written. When `before_save`
    /// fails, its error is returned and no config is written, so a step that
    /// must go with a new config (the first admin password) is done first: a
    /// config left without it would never be created again.
    pub fn create_installed_default_with<E: From<ConfigError>>(
        path: &Path,
        database_path: &str,
        before_save: impl FnOnce(&Self) -> Result<(), E>,
    ) -> Result<bool, E> {
        let Some(cfg) = Self::new_installed_default(path, database_path)? else {
            return Ok(false);
        };
        before_save(&cfg)?;
        cfg.save(path)?;
        Ok(true)
    }

    /// The config [`Self::create_installed_default`] would write at `path`, or
    /// `None` when a config is already there. Nothing is written.
    fn new_installed_default(path: &Path, database_path: &str) -> Result<Option<Self>, ConfigError> {
        // Package scripts run this on every install and upgrade, so an
        // existing file is never read or written. The existence check and the
        // write are not one atomic step: package managers serialise their
        // scripts, and save() renames a complete file into place, so a reader
        // never sees a partial config.
        //
        // Checked first, so a bad invocation is reported even when a config
        // exists. A line break would start a new KEY=VALUE line; a relative
        // path would depend on the directory the installer happened to run from.
        if !database_path.is_empty() {
            if database_path.contains(['\r', '\n']) {
                return Err(ConfigError::Invalid(
                    "The database path must not contain a line break".to_string(),
                ));
            }
            // The loader trims every value, so the service would open a different path than the
            // one the installer was given. Refusing is narrower than changing how values are read.
            let bytes = database_path.as_bytes();
            if bytes.first().is_some_and(|b| is_c_space(*b)) || bytes.last().is_some_and(|b| is_c_space(*b)) {
                return Err(ConfigError::Invalid(
                    "The database path must not start or end with whitespace".to_string(),
                ));
            }
            if !Path::new(database_path).is_absolute() {
                return Err(ConfigError::Invalid(format!(
                    "The database path must be absolute: {database_path}"
                )));
            }
            // A directory there can hold no database: a config naming it would leave a server
            // that cannot start, and no first password for the installer to show.
            sqlite_database_exists(Path::new(database_path))?;
        }

        // "Not found" is the answer we want; any other error means we cannot tell
        // whether a config is there, and overwriting one would lose the CURVE keys.
        // Something else at the path (a directory) is no config: reporting it as
        // one would leave an installation whose server cannot start.
        match fs::metadata(path) {
            Ok(metadata) if metadata.is_file() => {
                log::info!("Server config {} already exists; leaving it unchanged", path.display());
                return Ok(None);
            }
            Ok(_) => {
                return Err(ConfigError::Io(format!(
                    "{} exists but is not a regular file",
                    path.display()
                )));
            }
            Err(error) if is_not_found(&error) => {}
            Err(error) => {
                return Err(ConfigError::Io(format!("Cannot inspect {}: {error}", path.display())));
            }
        }

        log::info!("Creating server config {} for a new installation", path.display());
        let mut cfg = new_config_with_keys(path)?;
        // A safe default for a fresh install: the API is plain HTTP, so keep it off
        // the network until an administrator puts a TLS reverse proxy in front.
        cfg.api_host = "127.0.0.1".to_string();
        // The config directory is for config and keys; a package puts the database
        // in the data directory (backups, ownership and disk space differ).
        if !database_path.is_empty() {
            cfg.db_path = lexically_normal(Path::new(database_path))
                .to_string_lossy()
                .into_owned();
        }
        Ok(Some(cfg))
    }

    /// Writes the config to `path` atomically (SEC-15): an owner-only temp file
    /// is flushed, then renamed over the target, so a crash cannot truncate an
    /// existing config. On Linux, directories created here are limited to the
    /// owner. TRUSTED_PROXIES is written only when set.
    /// Fails with `Io` on an empty filename or any directory, write or rename
    /// failure.
    pub fn save(&self, path: &Path) -> Result<(), ConfigError> {
        log::debug!("Saving server config to {}", path.display());
        let text = path.to_string_lossy();
        if path.file_name().is_none() || text.ends_with(['/', '\\']) {
            return Err(ConfigError::Io(format!(
                "Invalid server config path: {}",
                path.display()
            )));
        }

        if let Some(parent) = path.parent().filter(|parent| !parent.as_os_str().is_empty()) {
            // Remember which ancestors do not exist yet: only directories created
            // here are restricted; a pre-existing directory (e.g. /tmp or /etc)
            // is never chmod-ed.
            let created: Vec<&Path> = parent
                .ancestors()
                .take_while(|dir| !dir.as_os_str().is_empty() && !dir.exists())
                .collect();

            if let Err(error) = fs::create_dir_all(parent)
                && !parent.is_dir()
            {
                return Err(ConfigError::Io(format!(
                    "Cannot create directory {}: {error}",
                    parent.display()
                )));
            }
            // SEC-15: the directory holds SERVER_SECRET_KEY and the Postgres DSN;
            // directories created by this call are restricted to the owner. (On
            // Windows the installer grants only SYSTEM/Administrators on the
            // config dir.)
            #[cfg(unix)]
            for dir in created {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|error| {
                    ConfigError::Io(format!("Cannot restrict permissions on {}: {error}", dir.display()))
                })?;
            }
            #[cfg(not(unix))]
            drop(created);
        }

        // SEC-15: write to a uniquely named, owner-only sibling temp file (created
        // exclusively, never world-readable) and rename it over the target so a
        // crash mid-write can never truncate an existing config.
        secure_file::write_private_file_atomic(path, self.render().as_bytes())?;
        Ok(())
    }

    /// The file text, in the key order the C++ server writes.
    fn render(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "BIND_ADDRESS={}", self.bind_address);
        let _ = writeln!(out, "ENROLLMENT_ADDRESS={}", self.enrollment_address);
        let _ = writeln!(out, "API_HOST={}", self.api_host);
        let _ = writeln!(out, "API_PORT={}", self.api_port);
        let _ = writeln!(out, "DB_PATH={}", self.db_path);
        let _ = writeln!(out, "DB_TYPE={}", self.db_type);
        let _ = writeln!(out, "POSTGRES_DSN={}", self.postgres_dsn);
        let _ = writeln!(out, "OFFLINE_AFTER_SECONDS={}", self.offline_after_seconds);
        let _ = writeln!(out, "LOG_LEVEL={}", self.log.level.name());
        let _ = writeln!(out, "LOG_MAX_SIZE_MB={}", self.log.max_size_mib);
        let _ = writeln!(out, "LOG_MAX_FILES={}", self.log.max_files);
        let _ = writeln!(out, "SERVER_PUBLIC_KEY={}", self.server_public_key);
        let _ = writeln!(out, "SERVER_SECRET_KEY={}", self.server_secret_key);
        if !self.trusted_proxies.is_empty() {
            let _ = writeln!(out, "TRUSTED_PROXIES={}", self.trusted_proxies.join(","));
        }
        out
    }
}

/// SEC-15: the file holds the server CURVE secret and possibly the Postgres
/// DSN: warn loudly when other users can read it.
fn warn_if_readable_by_others(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        const GROUP_OR_OTHERS_READ: u32 = 0o044;
        if let Ok(info) = fs::metadata(path)
            && info.permissions().mode() & GROUP_OR_OTHERS_READ != 0
        {
            log::warn!(
                "Server config is readable by group/others; it contains the server CURVE secret. Run: chmod 600 on the config file"
            );
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// Linux: `/etc/thewatcher/TheWatcherServer.conf`.
#[cfg(unix)]
#[allow(clippy::unnecessary_wraps)]
fn platform_default_path() -> Result<PathBuf, ConfigError> {
    Ok(PathBuf::from("/etc/thewatcher/TheWatcherServer.conf"))
}

/// Windows: `<common application data>\TheWatcher\TheWatcherServer.conf`.
///
/// Fail closed: guessing a folder (an environment variable or a fixed
/// C:\ProgramData) could point somewhere other users can write, and this
/// file holds the CURVE secret key. The caller can pass --config instead.
#[cfg(windows)]
fn platform_default_path() -> Result<PathBuf, ConfigError> {
    use std::os::windows::ffi::OsStringExt;

    use windows_sys::Win32::Foundation::MAX_PATH;
    use windows_sys::Win32::UI::Shell::{CSIDL_COMMON_APPDATA, SHGetFolderPathW};

    let mut buffer = [0u16; MAX_PATH as usize];
    // SAFETY: the buffer is MAX_PATH wide characters, which is what
    // SHGetFolderPathW writes at most; the window and token handles are
    // optional (null).
    let result = unsafe {
        SHGetFolderPathW(
            std::ptr::null_mut(),
            CSIDL_COMMON_APPDATA as i32,
            std::ptr::null_mut(),
            0,
            buffer.as_mut_ptr(),
        )
    };
    let length = buffer.iter().position(|&c| c == 0).unwrap_or(buffer.len());
    if result < 0 || length == 0 {
        return Err(ConfigError::Io(
            "Cannot determine the common application data folder; pass --config <path>".to_string(),
        ));
    }
    Ok(PathBuf::from(std::ffi::OsString::from_wide(&buffer[..length]))
        .join("TheWatcher")
        .join("TheWatcherServer.conf"))
}
