//! Command-line parsing (port of the option handling in `server/main.cpp`).
//!
//! [`parse_args`] is pure: it returns what was asked for and touches nothing,
//! so every option and error path is testable. The help text, the version
//! lines and the error messages are byte-for-byte the C++ server's, because
//! installers, package scripts and the Windows service call the binary with
//! these options.
//!
//! The order in which `main.cpp` acts is kept by [`Invocation`] and the helpers
//! below: `--help` and `--version` act as soon as the loop reaches them (so
//! they win over later arguments but not over an unknown argument before
//! them), then `--genkey`, then `--uninstall-service` (which needs no config),
//! then the `--db-path` check, the config path, the private config directory
//! and `--init-config`. What follows (the log file, the service, the server)
//! belongs to `app.rs`.

use std::ffi::OsString;
use std::fmt;
use std::path::{Path, PathBuf};

use thewatcher::crypto::CurveKeyPair;
use thewatcher::log_settings::LogSettings;
use thewatcher::version::VERSION;
use thewatcher_host::service_definition::{ServiceDefinition, StartType};

use crate::access::GLOBAL_TENANT_ID;
use crate::config::{ConfigError, ServerConfig, ensure_private_directory, sqlite_database_exists};
use crate::initial_password;
use crate::store::{UNSET_DATABASE, open_existing_store};

/// The service name used when `--service-name` is not given.
pub const DEFAULT_SERVICE_NAME: &str = "TheWatcherServer";

/// The log file, which lives beside the config unless `--log-dir` is given.
pub const LOG_FILE_NAME: &str = "TheWatcherServer.log";

/// The display name shown in `services.msc`.
pub const SERVICE_DISPLAY_NAME: &str = "TheWatcher Server";
/// The description shown in `services.msc`.
pub const SERVICE_DESCRIPTION: &str = "TheWatcher monitoring server";

/// Exit status of every failure `main.cpp` reports (a refused command line, a
/// config that cannot be created, a server that does not start).
pub const EXIT_FAILURE: u8 = 1;

/// What the command line asks the process to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Invocation {
    /// `--help` / `-h`: print the usage text, exit 0.
    Help,
    /// `--version`: print the version lines, exit 0.
    Version,
    /// `--genkey`: print a CURVE key pair, exit 0.
    Genkey,
    /// `--uninstall-service`: remove the service and exit. Needs no config:
    /// handled before the config path is resolved or its directory validated,
    /// so a machine with a loose or missing config directory can still
    /// uninstall. Logs to the console only.
    UninstallService { service_name: String },
    /// `--print-enrollment-token`: print the global tenant's enrollment token
    /// from the database of the config at `config_path` (the platform default
    /// when `None`) and exit, for headless installs and the release smoke
    /// tests (ADR-0021). Wins over `--init-config`, `--service` and
    /// `--install-service`, as the other commands that exit do.
    PrintEnrollmentToken { config_path: Option<String> },
    /// Everything else: `--init-config`, `--install-service`, `--service` or a
    /// normal run.
    Run(Options),
}

/// The options of a normal invocation. An option given an empty value counts
/// as not given, as in the C++ server (except `--service-name`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// `--config`: the config file; the platform default when absent.
    pub config_path: Option<String>,
    /// `--log-level`: overrides `LOG_LEVEL` in the config. Validated by the
    /// caller (see [`effective_log_settings`]), after `--init-config` has had
    /// its turn, as the C++ server does.
    pub log_level: Option<String>,
    /// `--log-dir`: where the log file goes; beside the config when absent.
    pub log_dir: Option<String>,
    pub service_name: String,
    pub init_config: bool,
    /// `--db-path`, for `--init-config` only.
    pub init_db_path: Option<String>,
    pub service: bool,
    pub install_service: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            config_path: None,
            log_level: None,
            log_dir: None,
            service_name: DEFAULT_SERVICE_NAME.to_string(),
            init_config: false,
            init_db_path: None,
            service: false,
            install_service: false,
        }
    }
}

/// A refused command line or a step before the server starts that failed. The
/// process prints [`CliError::message`] to standard error (and the usage text
/// to standard output for an unknown argument) and exits with [`EXIT_FAILURE`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliError {
    /// An unrecognised argument, or an option that needs a value and is last.
    UnknownArgument(String),
    /// `--db-path` without `--init-config`.
    DbPathWithoutInitConfig,
    /// The default config path cannot be determined (Windows without a common
    /// application data folder).
    CannotChooseConfigPath(String),
    /// The config directory is not private; the text names it and how to fix it.
    ConfigDirectory(String),
    /// `--init-config` could not create the config.
    CannotCreateConfig(String),
    /// `--init-config` could not write the built-in admin's first password
    /// beside the new config, so it wrote no config either; the text names the
    /// file.
    CannotWriteInitialPassword(String),
    /// `--log-level` is not a level.
    InvalidLogLevel(String),
    /// `--print-enrollment-token` could not read the token; the text says why.
    CannotReadEnrollmentToken(String),
    /// An argument that is not valid Unicode, shown with its invalid code
    /// units replaced.
    NotUnicode(String),
}

impl CliError {
    /// The line printed to standard error, without its newline.
    pub fn message(&self) -> String {
        match self {
            Self::UnknownArgument(argument) => format!("Unknown argument: {argument}"),
            // Ignoring it would leave an administrator believing the database was moved.
            Self::DbPathWithoutInitConfig => "--db-path can only be used with --init-config".to_string(),
            Self::CannotChooseConfigPath(reason) => format!("Cannot choose a config path: {reason}"),
            Self::ConfigDirectory(reason)
            | Self::InvalidLogLevel(reason)
            | Self::CannotWriteInitialPassword(reason) => reason.clone(),
            Self::CannotReadEnrollmentToken(reason) => format!("Cannot read the enrollment token: {reason}"),
            Self::CannotCreateConfig(reason) => format!("Cannot create the config: {reason}"),
            Self::NotUnicode(argument) => format!("Argument is not valid Unicode: {argument}"),
        }
    }

    /// Whether the usage text follows the message (on standard output).
    pub fn prints_usage(&self) -> bool {
        matches!(self, Self::UnknownArgument(_))
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message())
    }
}

impl std::error::Error for CliError {}

fn non_empty(value: String) -> Option<String> {
    (!value.is_empty()).then_some(value)
}

/// The value of `option`, or the "unknown argument" error that the C++ server
/// gives an option with no value after it (its `i + 1 < argc` guard falls
/// through to the unknown-argument branch).
fn value_of<S: Argument>(args: &mut impl Iterator<Item = S>, option: &str) -> Result<String, CliError> {
    args.next()
        .ok_or_else(|| CliError::UnknownArgument(option.to_string()))?
        .into_text()
}

/// One command-line argument: text already, or an `OsString` from the
/// operating system, read as text only when [`parse_args`] reaches it.
pub trait Argument {
    /// The argument as text. One that is not valid Unicode is refused rather
    /// than changed: replacing its invalid bytes would turn a path into a
    /// different one, and the paths the server keeps (the config path and
    /// those derived from it) are text.
    fn into_text(self) -> Result<String, CliError>;
}

impl Argument for OsString {
    fn into_text(self) -> Result<String, CliError> {
        self.into_string()
            .map_err(|arg| CliError::NotUnicode(arg.to_string_lossy().into_owned()))
    }
}

impl Argument for String {
    fn into_text(self) -> Result<String, CliError> {
        Ok(self)
    }
}

impl Argument for &str {
    fn into_text(self) -> Result<String, CliError> {
        Ok(self.to_string())
    }
}

/// Parses the arguments after the program name.
///
/// Like the C++ server, `--help` and `--version` act at once, so they win over
/// any argument after them but not over an unknown argument before them.
/// `--genkey` wins over every other option that parsed, then
/// `--uninstall-service`. Each argument is read as text only when it is
/// reached, so one that is not valid Unicode after `--help` or `--version`
/// does not stop them.
pub fn parse_args<I, S>(args: I) -> Result<Invocation, CliError>
where
    I: IntoIterator<Item = S>,
    S: Argument,
{
    let mut args = args.into_iter();
    let mut options = Options::default();
    let mut genkey = false;
    let mut uninstall_service = false;
    let mut print_enrollment_token = false;

    while let Some(arg) = args.next() {
        let arg = arg.into_text()?;
        let arg = arg.as_str();
        match arg {
            "--help" | "-h" => return Ok(Invocation::Help),
            "--version" => return Ok(Invocation::Version),
            "--genkey" => genkey = true,
            "--init-config" => options.init_config = true,
            "--db-path" => options.init_db_path = non_empty(value_of(&mut args, arg)?),
            "--service" => options.service = true,
            "--install-service" => options.install_service = true,
            "--uninstall-service" => uninstall_service = true,
            "--print-enrollment-token" => print_enrollment_token = true,
            "--service-name" => options.service_name = value_of(&mut args, arg)?,
            "--log-level" => options.log_level = non_empty(value_of(&mut args, arg)?),
            "--log-dir" => options.log_dir = non_empty(value_of(&mut args, arg)?),
            "--config" => options.config_path = non_empty(value_of(&mut args, arg)?),
            _ => return Err(CliError::UnknownArgument(arg.to_string())),
        }
    }

    if genkey {
        return Ok(Invocation::Genkey);
    }
    if uninstall_service {
        return Ok(Invocation::UninstallService {
            service_name: options.service_name,
        });
    }
    if !options.init_config && options.init_db_path.is_some() {
        return Err(CliError::DbPathWithoutInitConfig);
    }
    if print_enrollment_token {
        return Ok(Invocation::PrintEnrollmentToken {
            config_path: options.config_path,
        });
    }
    Ok(Invocation::Run(options))
}

/// The `--help` text. `program` is how the process was invoked (`argv[0]`).
pub fn usage(program: &str) -> String {
    format!(
        "Usage: {program} [options]\n\
Options:\n\
\x20 --config <path>   Config file path (default: platform-specific)\n\
\x20 --log-dir <path>  Directory of the log file (default: beside the config)\n\
\x20 --log-level <l>   Log file level: trace, debug, info, notice, warning, error,\n\
\x20                   critical or off (overrides LOG_LEVEL in the config)\n\
\x20 --genkey          Print a new CURVE keypair and exit\n\
\x20 --init-config     Create the config if it does not exist, then exit. The new\n\
\x20                   config has a CURVE keypair and API_HOST=127.0.0.1. Unless\n\
\x20                   its database exists, the password for the first sign-in\n\
\x20                   as thewatcher is written beside it. An existing config is\n\
\x20                   never changed.\n\
\x20 --db-path <path>  With --init-config: absolute path of the SQLite database\n\
\x20                   (default: thewatcher.db beside the config)\n\
\x20 --print-enrollment-token\n\
\x20                   Print the global tenant's enrollment token from the\n\
\x20                   database, then exit. Run it as the service account; it\n\
\x20                   creates nothing. Each tenant's admins also see its token\n\
\x20                   on the dashboard's Agents page.\n\
\x20 --service         Run under Windows Service Control Manager\n\
\x20 --service-name <n> Service name (default: TheWatcherServer)\n\
\x20 --install-service Install the Windows service and exit\n\
\x20 --uninstall-service Remove the Windows service and exit\n\
\x20 --version         Print the version and exit\n\
\x20 --help            Show this help\n"
    )
}

/// The `--version` output: the version line, then whether PostgreSQL storage
/// (the crate's `postgres` feature, the C++ `HAVE_LIBPQ`) is built in.
pub fn version_text() -> String {
    let postgres = if cfg!(feature = "postgres") {
        "enabled"
    } else {
        "disabled"
    };
    format!("TheWatcherServer {VERSION}\nPostgreSQL support: {postgres}\n")
}

/// The `--genkey` output: the public key line, then the secret key line.
pub fn genkey_text(keys: &CurveKeyPair) -> String {
    format!(
        "public_key: {}\nsecret_key: {}\n",
        keys.public_key_z85, keys.secret_key_z85
    )
}

/// The config file to use: `--config`, else the platform default.
pub fn config_path(options: &Options) -> Result<PathBuf, CliError> {
    config_path_or_default(options.config_path.as_deref())
}

/// `path` when given, else the platform default config path.
pub fn config_path_or_default(path: Option<&str>) -> Result<PathBuf, CliError> {
    match path {
        Some(path) => Ok(PathBuf::from(path)),
        None => ServerConfig::default_path().map_err(|error| CliError::CannotChooseConfigPath(error.to_string())),
    }
}

/// The directory the config lives in: its parent, or the current directory
/// for a bare file name.
pub fn config_directory(config_path: &Path) -> std::io::Result<PathBuf> {
    match config_path.parent().filter(|parent| !parent.as_os_str().is_empty()) {
        Some(parent) => Ok(parent.to_path_buf()),
        None => std::env::current_dir(),
    }
}

/// The log file: `TheWatcherServer.log` in `--log-dir`, else in the config's
/// directory (the current directory for a bare file name).
pub fn log_path(options: &Options, config_path: &Path) -> PathBuf {
    thewatcher::logging::log_path(options.log_dir.as_deref(), config_path, LOG_FILE_NAME)
}

/// The config holds the CURVE secret key and DB_PATH: refuse to start when
/// another user could replace it (or create the directory first). A missing
/// directory is created private. Runs before the log file is opened because
/// the log lives in the same directory.
pub fn prepare_config_directory(config_path: &Path) -> Result<(), CliError> {
    let directory = config_directory(config_path).map_err(|error| CliError::ConfigDirectory(error.to_string()))?;
    ensure_private_directory(&directory).map_err(|error| CliError::ConfigDirectory(error.to_string()))
}

/// `--init-config`: creates the config when it does not exist and returns the
/// lines to print on standard output (each with its newline). Package scripts
/// and installers run this on every install and upgrade, so an existing config
/// is never changed. It comes before the log file is opened so that a script
/// running as root leaves nothing behind that the service user cannot write.
///
/// A new config whose database does not exist yet also gets a new password
/// for the built-in admin's first sign-in, written beside it (ADR-0016), for
/// the installer to show. Any file left there from before is replaced: it
/// belonged to a database that is gone. The output names the file, never the
/// password. When the database exists, its accounts keep their passwords and
/// nothing is written. The password is written first, so when it cannot be
/// there is no config either and the next run tries both again.
pub fn init_config(config_path: &Path, database_path: Option<&str>) -> Result<String, CliError> {
    // The password is written before the config: a config is created only
    // once, so one written without its password would leave an install that
    // never shows one (the next run finds the config and stops there).
    let mut database_line = String::new();
    let created = ServerConfig::create_installed_default_with(
        config_path,
        database_path.unwrap_or_default(),
        |config| -> Result<(), InitConfigError> {
            // The database as the server will open it (the new config's path,
            // already absolute). A given --db-path was checked already; the
            // default one beside the config is checked here.
            let database = Path::new(&config.db_path);
            let exists = sqlite_database_exists(database)
                .map_err(|error| CliError::CannotWriteInitialPassword(error.to_string()))?;
            if exists {
                database_line = format!(
                    "The database {} already exists: its accounts keep their passwords\n",
                    database.display()
                );
            } else {
                let file = initial_password::path_beside_config(config_path);
                initial_password::write_new(&file)
                    .map_err(|error| CliError::CannotWriteInitialPassword(error.to_string()))?;
                database_line = format!(
                    "Wrote the password for the first sign-in as thewatcher to {}\n",
                    file.display()
                );
            }
            Ok(())
        },
    )
    .map_err(|error| match error {
        InitConfigError::Config(error) => CliError::CannotCreateConfig(error.to_string()),
        InitConfigError::Step(error) => error,
    })?;
    if !created {
        return Ok(format!(
            "Config already exists, left unchanged: {}\n",
            config_path.display()
        ));
    }
    Ok(format!("Created {}\n{database_line}", config_path.display()))
}

/// `--print-enrollment-token`: the global tenant's enrollment token, read from
/// the database of the config at `config_path`, with its newline, for
/// standard output (ADR-0021). Headless installs and the release smoke tests
/// use it; run it as the service account. It creates nothing: a missing
/// config, a missing SQLite database and one no server has set up yet are
/// errors. A config that is not private is refused as the server refuses it.
pub fn print_enrollment_token(config_path: &Path) -> Result<String, CliError> {
    let unreadable = CliError::CannotReadEnrollmentToken;
    // Checked first: preparing the directory would create a missing one.
    let exists = config_path
        .try_exists()
        .map_err(|error| unreadable(format!("cannot inspect {}: {error}", config_path.display())))?;
    if !exists {
        return Err(unreadable(format!(
            "there is no server config at {}",
            config_path.display()
        )));
    }
    prepare_config_directory(config_path)?;
    let config = ServerConfig::load(config_path).map_err(|error| unreadable(error.to_string()))?;
    let store = open_existing_store(&config.db_type, config.database_target())
        .map_err(|error| unreadable(format!("{error:#}")))?;
    let token = store
        .get_enrollment_token(GLOBAL_TENANT_ID)
        .map_err(|error| unreadable(error.to_string()))?
        .ok_or_else(|| unreadable(UNSET_DATABASE.to_string()))?;
    Ok(format!("{}\n", token.token))
}

/// Why `--init-config` failed: creating the config, or the step done just
/// before it is written.
enum InitConfigError {
    Config(ConfigError),
    Step(CliError),
}

impl From<ConfigError> for InitConfigError {
    fn from(error: ConfigError) -> Self {
        Self::Config(error)
    }
}

impl From<CliError> for InitConfigError {
    fn from(error: CliError) -> Self {
        Self::Step(error)
    }
}

/// The log settings in force: `base` (the defaults, then the config's) with
/// the `--log-level` override applied, which always wins.
pub fn effective_log_settings(base: LogSettings, cli_log_level: Option<&str>) -> Result<LogSettings, CliError> {
    let mut settings = base;
    if let Some(level) = cli_log_level {
        settings
            .set_level(level)
            .map_err(|error| CliError::InvalidLogLevel(error.to_string()))?;
    }
    Ok(settings)
}

/// What `--install-service` registers with the Windows Service Control
/// Manager. `executable_path` is the running executable. The options that the
/// service must keep using (`--config`, `--log-level` and `--log-dir`) are forwarded, so
/// they apply on every start.
///
/// Recovery is not part of the definition: the C++ server registers no failure
/// actions, and the Windows installer sets them with `sc.exe failure ...
/// restart` and the failure flag (ADR-0004).
pub fn service_definition(options: &Options, executable_path: &str) -> ServiceDefinition {
    let mut arguments = vec![
        "--service".to_string(),
        "--service-name".to_string(),
        options.service_name.clone(),
    ];
    if let Some(config) = &options.config_path {
        arguments.push("--config".to_string());
        arguments.push(config.clone());
    }
    if let Some(level) = &options.log_level {
        arguments.push("--log-level".to_string());
        arguments.push(level.clone());
    }
    if let Some(directory) = &options.log_dir {
        arguments.push("--log-dir".to_string());
        arguments.push(directory.clone());
    }
    ServiceDefinition {
        name: options.service_name.clone(),
        display_name: SERVICE_DISPLAY_NAME.to_string(),
        description: SERVICE_DESCRIPTION.to_string(),
        start_type: StartType::Automatic,
        account: None,
        executable_path: executable_path.to_string(),
        arguments,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Invocation, CliError> {
        parse_args(args.iter().copied())
    }

    /// `prefix` followed by a code unit that is not valid Unicode on this
    /// platform: byte 0xFF on Unix, an unpaired surrogate on Windows.
    fn not_unicode(prefix: &str) -> OsString {
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            let mut bytes = prefix.as_bytes().to_vec();
            bytes.push(0xFF);
            OsString::from_vec(bytes)
        }
        #[cfg(windows)]
        {
            use std::os::windows::ffi::OsStringExt;
            let mut wide: Vec<u16> = prefix.encode_utf16().collect();
            wide.push(0xD800);
            OsString::from_wide(&wide)
        }
    }

    // ---- arguments that are not Unicode ------------------------------------

    #[test]
    fn given_an_argument_that_is_not_unicode_when_parsed_then_it_is_refused_rather_than_changed() {
        // GIVEN a config path with a code unit that is not valid Unicode
        let args = vec![OsString::from("--config"), not_unicode("/etc/thewatcher/server")];

        // WHEN the arguments are parsed
        let result = parse_args(args);

        // THEN the argument is refused, naming it, instead of being changed into another path
        let Err(CliError::NotUnicode(shown)) = result else {
            panic!("expected a refusal, got {result:?}");
        };
        assert!(shown.starts_with("/etc/thewatcher/server"), "{shown}");
        assert_eq!(
            CliError::NotUnicode(shown.clone()).message(),
            format!("Argument is not valid Unicode: {shown}")
        );
        assert!(!CliError::NotUnicode(shown).prints_usage());
    }

    #[test]
    fn given_unicode_arguments_when_parsed_then_they_are_kept_as_given() {
        // GIVEN arguments with non-ASCII text
        let args = vec![OsString::from("--config"), OsString::from("/srv/données/server.conf")];

        // WHEN parsed
        let result = parse_args(args);

        // THEN the path is kept exactly
        let Ok(Invocation::Run(options)) = result else {
            panic!("expected a run, got {result:?}");
        };
        assert_eq!(options.config_path.as_deref(), Some("/srv/données/server.conf"));
    }

    #[test]
    fn given_help_or_version_before_an_argument_that_is_not_unicode_when_parsed_then_they_still_act() {
        // GIVEN --help, -h and --version, each followed by an argument that is not valid Unicode
        for (option, expected) in [
            ("--help", Invocation::Help),
            ("-h", Invocation::Help),
            ("--version", Invocation::Version),
        ] {
            let args = vec![OsString::from(option), not_unicode("junk")];

            // WHEN parsed
            let result = parse_args(args);

            // THEN they act at once, as they win over every later argument
            assert_eq!(result, Ok(expected), "{option}");
        }
    }

    #[test]
    fn given_an_argument_that_is_not_unicode_before_help_when_parsed_then_it_is_refused() {
        // GIVEN an argument that is not valid Unicode, then --help
        let args = vec![not_unicode("junk"), OsString::from("--help")];

        // WHEN parsed
        let result = parse_args(args);

        // THEN it is refused, as an unknown argument before --help is
        assert!(matches!(result, Err(CliError::NotUnicode(_))), "{result:?}");
    }

    fn run_options(args: &[&str]) -> Options {
        match parse(args) {
            Ok(Invocation::Run(options)) => options,
            other => panic!("expected a run, got {other:?}"),
        }
    }

    // ---- parsing -------------------------------------------------------

    #[test]
    fn given_no_arguments_when_parsed_then_a_normal_run_with_the_defaults_is_requested() {
        // GIVEN no arguments
        // WHEN parsed
        let options = run_options(&[]);

        // THEN it is a normal run with the default service name and nothing else set
        assert_eq!(options, Options::default());
        assert_eq!(options.service_name, "TheWatcherServer");
        assert_eq!(options.config_path, None);
        assert!(!options.init_config && !options.service && !options.install_service);
    }

    #[test]
    fn given_help_in_either_spelling_when_parsed_then_help_is_requested() {
        // GIVEN --help and -h
        // WHEN parsed
        // THEN both ask for the usage text
        assert_eq!(parse(&["--help"]), Ok(Invocation::Help));
        assert_eq!(parse(&["-h"]), Ok(Invocation::Help));
    }

    #[test]
    fn given_version_when_parsed_then_the_version_is_requested() {
        // GIVEN --version
        // WHEN parsed
        // THEN the version is requested
        assert_eq!(parse(&["--version"]), Ok(Invocation::Version));
    }

    #[test]
    fn given_help_before_an_unknown_argument_when_parsed_then_help_wins() {
        // GIVEN --help followed by something unknown
        // WHEN parsed
        // THEN help acts at once, as the C++ loop returns on it
        assert_eq!(parse(&["--help", "--bogus"]), Ok(Invocation::Help));
        assert_eq!(parse(&["--version", "--bogus"]), Ok(Invocation::Version));
    }

    #[test]
    fn given_an_unknown_argument_before_help_when_parsed_then_the_unknown_argument_is_refused() {
        // GIVEN an unknown argument followed by --help
        // WHEN parsed
        let result = parse(&["--bogus", "--help"]);

        // THEN the unknown argument is refused
        assert_eq!(result, Err(CliError::UnknownArgument("--bogus".to_string())));
    }

    #[test]
    fn given_genkey_when_parsed_then_it_wins_over_the_other_options() {
        // GIVEN --genkey with a config path, an install request and a stray --db-path
        // WHEN parsed
        let result = parse(&["--config", "x.conf", "--genkey", "--install-service", "--db-path", "p"]);

        // THEN only the key pair is requested, and the --db-path check never runs
        assert_eq!(result, Ok(Invocation::Genkey));
    }

    #[test]
    fn given_uninstall_service_when_parsed_then_it_is_requested_with_its_service_name_before_any_config_check() {
        // GIVEN --uninstall-service with a custom name and a --db-path that would be refused
        // WHEN parsed
        let result = parse(&["--db-path", "p", "--uninstall-service", "--service-name", "Mon"]);

        // THEN the service is removed without looking at the config options
        assert_eq!(
            result,
            Ok(Invocation::UninstallService {
                service_name: "Mon".to_string()
            })
        );
    }

    #[test]
    fn given_uninstall_service_without_a_name_when_parsed_then_the_default_name_is_used() {
        // GIVEN --uninstall-service alone
        // WHEN parsed
        let result = parse(&["--uninstall-service"]);

        // THEN the default service name is used
        assert_eq!(
            result,
            Ok(Invocation::UninstallService {
                service_name: "TheWatcherServer".to_string()
            })
        );
    }

    #[test]
    fn given_genkey_and_uninstall_service_when_parsed_then_genkey_wins() {
        // GIVEN both
        // WHEN parsed
        // THEN genkey is first, as in main.cpp
        assert_eq!(parse(&["--uninstall-service", "--genkey"]), Ok(Invocation::Genkey));
    }

    #[test]
    fn given_every_value_option_when_parsed_then_each_is_recorded() {
        // GIVEN every option that takes a value, and the flags
        let options = run_options(&[
            "--config",
            "C:/x/server.conf",
            "--log-level",
            "debug",
            "--service-name",
            "Mon",
            "--init-config",
            "--db-path",
            "/data/thewatcher.db",
            "--service",
            "--install-service",
        ]);

        // THEN each is recorded
        assert_eq!(options.config_path.as_deref(), Some("C:/x/server.conf"));
        assert_eq!(options.log_level.as_deref(), Some("debug"));
        assert_eq!(options.service_name, "Mon");
        assert!(options.init_config);
        assert_eq!(options.init_db_path.as_deref(), Some("/data/thewatcher.db"));
        assert!(options.service);
        assert!(options.install_service);
    }

    #[test]
    fn given_a_value_option_that_is_last_when_parsed_then_it_is_an_unknown_argument() {
        // GIVEN each value option with no value after it
        for option in ["--config", "--db-path", "--service-name", "--log-level", "--log-dir"] {
            // WHEN parsed
            let result = parse(&[option]);

            // THEN it is refused as an unknown argument, as the C++ i + 1 < argc guard does
            assert_eq!(result, Err(CliError::UnknownArgument(option.to_string())), "{option}");
        }
    }

    #[test]
    fn given_empty_values_when_parsed_then_config_log_level_and_db_path_count_as_not_given() {
        // GIVEN empty values
        let options = run_options(&["--config", "", "--log-level", "", "--log-dir", ""]);

        // THEN they are not given
        assert_eq!(options.config_path, None);
        assert_eq!(options.log_level, None);
        assert_eq!(options.log_dir, None);
        // AND an empty --db-path is not a --db-path without --init-config
        assert!(matches!(parse(&["--db-path", ""]), Ok(Invocation::Run(_))));
    }

    #[test]
    fn given_an_empty_service_name_when_parsed_then_it_is_kept_empty_as_in_the_cpp_server() {
        // GIVEN --service-name with an empty value
        // WHEN parsed
        let options = run_options(&["--service-name", ""]);

        // THEN the empty name is kept (the C++ server assigns it as it is)
        assert_eq!(options.service_name, "");
    }

    #[test]
    fn given_a_repeated_option_when_parsed_then_the_last_value_wins() {
        // GIVEN --config twice
        // WHEN parsed
        let options = run_options(&["--config", "a.conf", "--config", "b.conf"]);

        // THEN the last wins
        assert_eq!(options.config_path.as_deref(), Some("b.conf"));
    }

    #[test]
    fn given_db_path_without_init_config_when_parsed_then_it_is_refused_rather_than_ignored() {
        // GIVEN --db-path without --init-config
        // WHEN parsed
        let result = parse(&["--db-path", "/data/thewatcher.db"]);

        // THEN it is refused
        assert_eq!(result, Err(CliError::DbPathWithoutInitConfig));
    }

    #[test]
    fn given_db_path_with_init_config_in_either_order_when_parsed_then_it_is_accepted() {
        // GIVEN --db-path before and after --init-config
        // WHEN parsed
        let before = run_options(&["--db-path", "/d.db", "--init-config"]);
        let after = run_options(&["--init-config", "--db-path", "/d.db"]);

        // THEN both are accepted
        assert_eq!(before, after);
        assert_eq!(before.init_db_path.as_deref(), Some("/d.db"));
    }

    #[test]
    fn given_print_enrollment_token_when_parsed_then_it_is_requested_with_the_config_path() {
        // GIVEN --print-enrollment-token, with and without --config
        // WHEN parsed
        // THEN it is requested, carrying the config path when one is given
        assert_eq!(
            parse(&["--print-enrollment-token", "--config", "/etc/x.conf"]),
            Ok(Invocation::PrintEnrollmentToken {
                config_path: Some("/etc/x.conf".to_string())
            })
        );
        assert_eq!(
            parse(&["--print-enrollment-token"]),
            Ok(Invocation::PrintEnrollmentToken { config_path: None })
        );
    }

    #[test]
    fn given_print_enrollment_token_with_a_command_that_runs_or_writes_when_parsed_then_printing_wins() {
        // GIVEN --print-enrollment-token beside --init-config, --service or --install-service
        for other in ["--init-config", "--service", "--install-service"] {
            // WHEN parsed
            let result = parse(&[other, "--print-enrollment-token"]);

            // THEN only the token is printed: nothing is created, started or installed
            assert_eq!(
                result,
                Ok(Invocation::PrintEnrollmentToken { config_path: None }),
                "{other}"
            );
        }
        // AND --genkey still wins over it, as over everything
        assert_eq!(parse(&["--print-enrollment-token", "--genkey"]), Ok(Invocation::Genkey));
    }

    #[test]
    fn given_print_enrollment_token_with_db_path_when_parsed_then_db_path_is_still_refused() {
        // GIVEN --db-path without --init-config
        // WHEN parsed with --print-enrollment-token
        let result = parse(&["--print-enrollment-token", "--db-path", "/d.db"]);

        // THEN --db-path is refused rather than ignored
        assert_eq!(result, Err(CliError::DbPathWithoutInitConfig));
    }

    #[test]
    fn given_agent_only_options_when_parsed_then_they_are_unknown_to_the_server() {
        // GIVEN options of the agent
        for option in [
            "--server",
            "--server-host",
            "--enrollment-token",
            "--insecure",
            "--server-key",
        ] {
            // WHEN parsed
            let result = parse(&[option, "x"]);

            // THEN the server refuses them
            assert_eq!(result, Err(CliError::UnknownArgument(option.to_string())), "{option}");
        }
    }

    // ---- texts ---------------------------------------------------------

    #[test]
    fn given_an_unknown_argument_when_its_error_is_rendered_then_the_message_and_usage_follow_the_cpp_server() {
        // GIVEN an unknown argument
        let error = CliError::UnknownArgument("--bogus".to_string());

        // THEN the message is "Unknown argument: --bogus" and the usage follows
        assert_eq!(error.message(), "Unknown argument: --bogus");
        assert_eq!(error.to_string(), "Unknown argument: --bogus");
        assert!(error.prints_usage());
        assert!(!CliError::DbPathWithoutInitConfig.prints_usage());
    }

    #[test]
    fn given_each_failure_when_its_message_is_rendered_then_it_is_the_cpp_text() {
        // GIVEN each failure
        // THEN the messages are those main.cpp prints
        assert_eq!(
            CliError::DbPathWithoutInitConfig.message(),
            "--db-path can only be used with --init-config"
        );
        assert_eq!(
            CliError::CannotChooseConfigPath("boom".to_string()).message(),
            "Cannot choose a config path: boom"
        );
        assert_eq!(
            CliError::CannotCreateConfig("boom".to_string()).message(),
            "Cannot create the config: boom"
        );
        assert_eq!(CliError::ConfigDirectory("dir text".to_string()).message(), "dir text");
        assert_eq!(
            CliError::InvalidLogLevel("Unknown log level: x".to_string()).message(),
            "Unknown log level: x"
        );
    }

    #[test]
    fn given_a_program_name_when_the_usage_is_built_then_it_is_exactly_the_cpp_help() {
        // GIVEN a program name
        // WHEN the usage is built
        let text = usage("TheWatcherServer");

        // THEN it is byte for byte the text of print_usage in main.cpp
        let expected = "Usage: TheWatcherServer [options]\n\
Options:\n  \
--config <path>   Config file path (default: platform-specific)\n  \
--log-dir <path>  Directory of the log file (default: beside the config)\n  \
--log-level <l>   Log file level: trace, debug, info, notice, warning, error,\n                    \
critical or off (overrides LOG_LEVEL in the config)\n  \
--genkey          Print a new CURVE keypair and exit\n  \
--init-config     Create the config if it does not exist, then exit. The new\n                    \
config has a CURVE keypair and API_HOST=127.0.0.1. Unless\n                    \
its database exists, the password for the first sign-in\n                    \
as thewatcher is written beside it. An existing config is\n                    \
never changed.\n  \
--db-path <path>  With --init-config: absolute path of the SQLite database\n                    \
(default: thewatcher.db beside the config)\n  \
--print-enrollment-token\n                    \
Print the global tenant's enrollment token from the\n                    \
database, then exit. Run it as the service account; it\n                    \
creates nothing. Each tenant's admins also see its token\n                    \
on the dashboard's Agents page.\n  \
--service         Run under Windows Service Control Manager\n  \
--service-name <n> Service name (default: TheWatcherServer)\n  \
--install-service Install the Windows service and exit\n  \
--uninstall-service Remove the Windows service and exit\n  \
--version         Print the version and exit\n  \
--help            Show this help\n";
        assert_eq!(text, expected);
    }

    #[test]
    fn given_the_usage_when_read_then_it_names_every_option_the_parser_accepts() {
        // GIVEN the usage text
        let text = usage("x");

        // THEN every accepted long option is documented
        for option in [
            "--config",
            "--log-level",
            "--genkey",
            "--init-config",
            "--db-path",
            "--service ",
            "--service-name",
            "--install-service",
            "--uninstall-service",
            "--print-enrollment-token",
            "--version",
            "--help",
        ] {
            assert!(text.contains(option), "{option}");
        }
    }

    #[test]
    fn given_the_build_when_the_version_text_is_built_then_the_first_line_names_the_binary_and_the_version() {
        // GIVEN the compiled crate
        // WHEN the --version text is built
        let text = version_text();
        let mut lines = text.lines();

        // THEN the first line is "TheWatcherServer <version>", as scripts/check_binary_version.py reads it
        assert_eq!(lines.next(), Some(format!("TheWatcherServer {VERSION}").as_str()));
        assert!(text.ends_with('\n'));
    }

    #[test]
    fn given_the_postgres_feature_when_the_version_text_is_built_then_the_second_line_says_whether_it_is_enabled() {
        // GIVEN the crate built with or without its postgres feature
        // WHEN the --version text is built
        let text = version_text();

        // THEN the second line says so
        let expected = if cfg!(feature = "postgres") {
            "PostgreSQL support: enabled"
        } else {
            "PostgreSQL support: disabled"
        };
        assert_eq!(text.lines().nth(1), Some(expected));
        assert_eq!(text.lines().count(), 2);
    }

    #[test]
    fn given_a_key_pair_when_the_genkey_text_is_built_then_the_public_key_line_precedes_the_secret_key_line() {
        // GIVEN a key pair
        let keys = CurveKeyPair {
            public_key_z85: "P".repeat(40),
            secret_key_z85: "S".repeat(40),
        };

        // WHEN the --genkey text is built
        let text = genkey_text(&keys);

        // THEN it is the C++ format
        assert_eq!(
            text,
            format!("public_key: {}\nsecret_key: {}\n", "P".repeat(40), "S".repeat(40))
        );
    }

    #[test]
    fn given_a_generated_key_pair_when_the_genkey_text_is_built_then_both_keys_are_40_characters() {
        // GIVEN a freshly generated key pair
        let keys = thewatcher::crypto::generate_curve_keypair().expect("a key pair");

        // WHEN the --genkey text is built
        let text = genkey_text(&keys);

        // THEN both keys are 40 character z85 values
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0].strip_prefix("public_key: ").map(str::len), Some(40));
        assert_eq!(lines[1].strip_prefix("secret_key: ").map(str::len), Some(40));
    }

    // ---- config path, log level, directory -------------------------------

    #[test]
    fn given_a_config_option_when_the_config_path_is_chosen_then_it_is_used_as_given() {
        // GIVEN --config
        let options = Options {
            config_path: Some("some/dir/server.conf".to_string()),
            ..Options::default()
        };

        // THEN that path is used
        assert_eq!(config_path(&options), Ok(PathBuf::from("some/dir/server.conf")));
    }

    #[test]
    fn given_no_config_option_when_the_config_path_is_chosen_then_the_platform_default_is_used() {
        // GIVEN no --config
        // WHEN the path is chosen
        let path = config_path(&Options::default()).expect("a default path");

        // THEN it is the platform default
        assert_eq!(path.file_name().and_then(|n| n.to_str()), Some("TheWatcherServer.conf"));
    }

    #[test]
    fn given_a_config_path_when_the_log_path_is_built_then_it_is_beside_the_config_or_in_the_log_dir() {
        // GIVEN a config path with a directory, without and with --log-dir
        let config = Path::new("conf-dir/TheWatcherServer.conf");
        // WHEN the log path is built
        // THEN the log file is TheWatcherServer.log in the same directory, or in the one named
        assert_eq!(
            log_path(&run_options(&[]), config),
            Path::new("conf-dir").join("TheWatcherServer.log")
        );
        assert_eq!(
            log_path(&run_options(&["--log-dir", "logs"]), config),
            Path::new("logs").join("TheWatcherServer.log")
        );
    }

    #[test]
    fn given_a_bare_config_file_name_when_the_directory_is_chosen_then_it_is_the_current_directory() {
        // GIVEN a config path with no directory
        // WHEN the directory is chosen
        let directory = config_directory(Path::new("server.conf")).expect("a directory");

        // THEN it is the current directory
        assert_eq!(directory, std::env::current_dir().expect("cwd"));
        assert_eq!(
            config_directory(Path::new("a/b.conf")).expect("a directory"),
            Path::new("a")
        );
    }

    #[test]
    fn given_no_log_level_when_the_settings_are_built_then_the_base_settings_are_kept() {
        // GIVEN the defaults and no --log-level
        // WHEN the effective settings are built
        let settings = effective_log_settings(LogSettings::default(), None).expect("settings");

        // THEN they are unchanged
        assert_eq!(settings, LogSettings::default());
    }

    #[test]
    fn given_a_log_level_when_the_settings_are_built_then_it_overrides_the_config_level_only() {
        // GIVEN a config with level warning, 3 MiB and 7 backups, and --log-level debug
        let mut from_config = LogSettings::default();
        from_config.set_level("warning").expect("level");
        from_config.set_max_size_mib("3").expect("size");
        from_config.set_max_files("7").expect("files");

        // WHEN the effective settings are built
        let settings = effective_log_settings(from_config, Some("debug")).expect("settings");

        // THEN --log-level wins and the rotation settings stay
        assert_eq!(settings.level.name(), "debug");
        assert_eq!(settings.max_size_mib, 3);
        assert_eq!(settings.max_files, 7);
    }

    #[test]
    fn given_an_unknown_log_level_when_the_settings_are_built_then_the_error_is_the_level_text() {
        // GIVEN --log-level chatty
        // WHEN the effective settings are built
        let result = effective_log_settings(LogSettings::default(), Some("chatty"));

        // THEN it fails with the log settings' message
        assert_eq!(
            result,
            Err(CliError::InvalidLogLevel("Unknown log level: chatty".to_string()))
        );
    }

    // ---- --init-config ---------------------------------------------------

    #[test]
    fn given_no_config_when_init_config_runs_then_it_creates_one_and_reports_created_without_printing_the_token() {
        // GIVEN a clean directory
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("TheWatcherServer.conf");

        // WHEN --init-config runs
        let output = init_config(&path, None).expect("created");

        // THEN the config exists with the packaging defaults, and the output names it and the
        // file holding the admin's first password (ADR-0016)
        let password_file = dir.path().join(initial_password::FILE_NAME);
        assert_eq!(
            output,
            format!(
                "Created {}\nWrote the password for the first sign-in as thewatcher to {}\n",
                path.display(),
                password_file.display()
            )
        );
        let cfg = ServerConfig::load_or_create(&path).expect("loads");
        assert_eq!(cfg.api_host, "127.0.0.1");
        assert_eq!(cfg.server_public_key.len(), 40);
        assert_eq!(cfg.server_secret_key.len(), 40);
        // AND it sets no enrollment token: each tenant's is in the database (ADR-0021)
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(!text.contains("ENROLLMENT_TOKEN"), "{text}");
        // AND nothing but the config and the password file was written (no log file)
        let mut names: Vec<_> = std::fs::read_dir(dir.path())
            .expect("list")
            .map(|entry| entry.expect("entry").file_name())
            .collect();
        names.sort();
        assert_eq!(names, ["TheWatcherServer.conf", initial_password::FILE_NAME]);
    }

    #[test]
    fn given_an_existing_config_when_init_config_runs_again_then_it_is_reported_and_left_byte_for_byte_unchanged() {
        // GIVEN a config that --init-config created
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("TheWatcherServer.conf");
        init_config(&path, None).expect("created");
        let before = std::fs::read(&path).expect("read");

        // WHEN --init-config runs again
        let output = init_config(&path, Some(&dir.path().join("other.db").to_string_lossy())).expect("answer");

        // THEN it says so and the file is unchanged
        assert_eq!(
            output,
            format!("Config already exists, left unchanged: {}\n", path.display())
        );
        assert_eq!(std::fs::read(&path).expect("read"), before);
    }

    #[test]
    fn given_a_database_path_when_init_config_runs_then_the_config_points_at_it() {
        // GIVEN a clean directory and an absolute database path elsewhere
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("TheWatcherServer.conf");
        let database = dir.path().join("data").join("thewatcher.db");

        // WHEN --init-config runs with --db-path
        init_config(&path, Some(&database.to_string_lossy())).expect("created");

        // THEN DB_PATH is the given database path
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(text.contains(&format!(
            "DB_PATH={}\n",
            crate::config::lexically_normal(&database).display()
        )));
    }

    #[test]
    fn given_a_relative_database_path_when_init_config_runs_then_it_is_refused_and_nothing_is_written() {
        // GIVEN a clean directory
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("TheWatcherServer.conf");

        // WHEN --init-config runs with a relative --db-path
        let result = init_config(&path, Some("data/thewatcher.db"));

        // THEN it is refused with the C++ text and nothing is written
        assert_eq!(
            result,
            Err(CliError::CannotCreateConfig(
                "The database path must be absolute: data/thewatcher.db".to_string()
            ))
        );
        assert!(!path.exists());
    }

    // ---- --install-service -----------------------------------------------

    #[test]
    fn given_default_options_when_the_service_definition_is_built_then_it_runs_the_executable_as_a_service() {
        // GIVEN default options
        // WHEN the service definition is built
        let definition = service_definition(&Options::default(), "C:/Program Files/TheWatcher/TheWatcherServer.exe");

        // THEN it is what main.cpp registers
        assert_eq!(definition.name, "TheWatcherServer");
        assert_eq!(definition.display_name, "TheWatcher Server");
        assert_eq!(definition.description, "TheWatcher monitoring server");
        assert_eq!(definition.start_type, StartType::Automatic);
        assert_eq!(definition.account, None);
        assert_eq!(
            definition.executable_path,
            "C:/Program Files/TheWatcher/TheWatcherServer.exe"
        );
        assert_eq!(
            definition.arguments,
            ["--service", "--service-name", "TheWatcherServer"]
        );
    }

    #[test]
    fn given_config_and_log_level_when_the_service_definition_is_built_then_they_are_forwarded_in_the_cpp_order() {
        // GIVEN options with a service name, config and log level
        let options = run_options(&[
            "--install-service",
            "--service-name",
            "Mon",
            "--config",
            "D:/conf/server.conf",
            "--log-level",
            "debug",
            "--log-dir",
            "D:/logs",
        ]);

        // WHEN the service definition is built
        let definition = service_definition(&options, "/usr/bin/TheWatcherServer");

        // THEN the arguments are --service, --service-name, --config, --log-level, --log-dir in that order
        assert_eq!(definition.name, "Mon");
        assert_eq!(
            definition.arguments,
            [
                "--service",
                "--service-name",
                "Mon",
                "--config",
                "D:/conf/server.conf",
                "--log-level",
                "debug",
                "--log-dir",
                "D:/logs"
            ]
        );
    }

    #[test]
    fn given_a_service_definition_when_its_command_line_is_built_then_each_argument_is_quoted_for_the_scm() {
        // GIVEN a definition whose executable and config path contain spaces
        let options = Options {
            config_path: Some("C:\\Program Data\\TheWatcher\\server.conf".to_string()),
            ..Options::default()
        };
        let definition = service_definition(&options, "C:\\Program Files\\TheWatcher\\TheWatcherServer.exe");

        // WHEN the command line is built
        let line = definition.command_line();

        // THEN every argument is quoted, as the C++ server does, so CommandLineToArgvW splits them back
        assert_eq!(
            line,
            "\"C:\\Program Files\\TheWatcher\\TheWatcherServer.exe\" \"--service\" \"--service-name\" \
             \"TheWatcherServer\" \"--config\" \"C:\\Program Data\\TheWatcher\\server.conf\""
        );
    }
}
