//! Command-line parsing (port of the option handling in `agent/main.cpp`).
//!
//! [`parse_args`] is pure: it returns what was asked for and touches nothing,
//! so every option and error path is testable. The help text, the version line
//! and the error messages are byte-for-byte the C++ agent's, because installers
//! and package scripts call the binary with these options.

use std::ffi::OsString;
use std::fmt;

use thewatcher::crypto::CurveKeyPair;
use thewatcher::version::VERSION;

/// The service name used when `--service-name` is not given.
pub const DEFAULT_SERVICE_NAME: &str = "TheWatcherAgent";

/// Exit status of every refused command line (as in the C++ agent).
pub const EXIT_USAGE: u8 = 1;

/// What the command line asks the process to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Invocation {
    /// `--help` / `-h`: print the usage text, exit 0.
    Help,
    /// `--version`: print the version line, exit 0.
    Version,
    /// `--genkey`: print a CURVE key pair, exit 0.
    Genkey,
    /// Everything else: the options for `--init-config`, the service
    /// commands or a normal run.
    Run(Box<Options>),
}

/// The options of a normal invocation. An option given an empty value counts
/// as not given, as in the C++ agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    pub config_path: Option<String>,
    /// `--server`: server data address for this process only (issue #150).
    pub server: Option<String>,
    /// `--enrollment`: enrollment address for this process only.
    pub enrollment: Option<String>,
    /// `--server-key`: server CURVE public key for this process only.
    pub server_key: Option<String>,
    /// `--log-level`: overrides `LOG_LEVEL` in the config. Validated by the
    /// caller, after `--init-config` has had its turn, as the C++ agent does.
    pub log_level: Option<String>,
    /// `--log-dir`: where the log file goes; beside the config when absent.
    pub log_dir: Option<String>,
    pub service_name: String,
    pub init_config: bool,
    /// `--server-host`, for `--init-config` only.
    pub init_server_host: Option<String>,
    /// `--enrollment-token`, for `--init-config` only.
    pub init_enrollment_token: Option<String>,
    /// `--insecure`: allow enrollment without a server key pin, this process
    /// only (SEC-08).
    pub insecure: bool,
    pub service: bool,
    pub install_service: bool,
    pub uninstall_service: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            config_path: None,
            server: None,
            enrollment: None,
            server_key: None,
            log_level: None,
            log_dir: None,
            service_name: DEFAULT_SERVICE_NAME.to_string(),
            init_config: false,
            init_server_host: None,
            init_enrollment_token: None,
            insecure: false,
            service: false,
            install_service: false,
            uninstall_service: false,
        }
    }
}

/// A refused command line. The process prints [`CliError::message`] to
/// standard error (and the usage text to standard output for an unknown
/// argument) and exits with [`EXIT_USAGE`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliError {
    /// An unrecognised argument, or an option that needs a value and is last.
    UnknownArgument(String),
    /// `--server-host` or `--enrollment-token` without `--init-config`.
    InitOptionsWithoutInitConfig,
    /// `--init-config` without `--server-host`.
    InitConfigNeedsServerHost,
    /// An argument that is not valid Unicode, shown with its invalid code
    /// units replaced.
    NotUnicode(String),
}

impl CliError {
    /// The line printed to standard error, without its newline.
    pub fn message(&self) -> String {
        match self {
            Self::UnknownArgument(argument) => format!("Unknown argument: {argument}"),
            Self::InitOptionsWithoutInitConfig => {
                // The host and token only mean something to --init-config; ignoring
                // them would leave an administrator believing the agent was pointed
                // somewhere.
                "--server-host and --enrollment-token can only be used with --init-config".to_string()
            }
            Self::InitConfigNeedsServerHost => "--init-config needs --server-host <host>".to_string(),
            Self::NotUnicode(argument) => format!("Argument is not valid Unicode: {argument}"),
        }
    }

    /// Whether the usage text follows the message.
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

/// The value of `option`, or the "unknown argument" error that the C++ agent
/// gives an option with no value after it.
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
    /// different one, and the paths the agent keeps (the config path and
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
/// Like the C++ agent, `--help` and `--version` act at once, so they win over
/// any argument after them but not over an unknown argument before them. Each
/// argument is read as text only when it is reached, so one that is not valid
/// Unicode after `--help` or `--version` does not stop them.
pub fn parse_args<I, S>(args: I) -> Result<Invocation, CliError>
where
    I: IntoIterator<Item = S>,
    S: Argument,
{
    let mut args = args.into_iter();
    let mut options = Options::default();
    let mut genkey = false;

    while let Some(arg) = args.next() {
        let arg = arg.into_text()?;
        let arg = arg.as_str();
        match arg {
            "--help" | "-h" => return Ok(Invocation::Help),
            "--version" => return Ok(Invocation::Version),
            "--genkey" => genkey = true,
            "--init-config" => options.init_config = true,
            "--server-host" => options.init_server_host = non_empty(value_of(&mut args, arg)?),
            "--enrollment-token" => options.init_enrollment_token = non_empty(value_of(&mut args, arg)?),
            "--service" => options.service = true,
            "--install-service" => options.install_service = true,
            "--uninstall-service" => options.uninstall_service = true,
            "--service-name" => options.service_name = value_of(&mut args, arg)?,
            "--log-level" => options.log_level = non_empty(value_of(&mut args, arg)?),
            "--log-dir" => options.log_dir = non_empty(value_of(&mut args, arg)?),
            "--config" => options.config_path = non_empty(value_of(&mut args, arg)?),
            "--server" => options.server = non_empty(value_of(&mut args, arg)?),
            "--enrollment" => options.enrollment = non_empty(value_of(&mut args, arg)?),
            "--server-key" => options.server_key = non_empty(value_of(&mut args, arg)?),
            "--insecure" => options.insecure = true,
            _ => return Err(CliError::UnknownArgument(arg.to_string())),
        }
    }

    if genkey {
        return Ok(Invocation::Genkey);
    }
    let has_init_options = options.init_server_host.is_some() || options.init_enrollment_token.is_some();
    if !options.init_config && has_init_options {
        return Err(CliError::InitOptionsWithoutInitConfig);
    }
    if options.init_config && options.init_server_host.is_none() {
        return Err(CliError::InitConfigNeedsServerHost);
    }
    Ok(Invocation::Run(Box::new(options)))
}

/// The `--help` text. `program` is how the process was invoked (`argv[0]`).
pub fn usage(program: &str) -> String {
    format!(
        "Usage: {program} [options]\n\
Options:\n\
\x20 --config <path>   Config file path (default: platform-specific)\n\
\x20 --server <addr>   Server ZMQ address (e.g. tcp://host:5555)\n\
\x20 --enrollment <a>  Enrollment ZMQ address\n\
\x20 --server-key <k>  Server CURVE public key (40-char z85)\n\
\x20 --insecure        Allow enrollment replies without a server key pin\n\
\x20                   (data plane runs unencrypted; use only on\n\
\x20                   trusted networks)\n\
\x20 --log-dir <path>  Directory of the log file (default: beside the config)\n\
\x20 --log-level <l>   Log file level: trace, debug, info, notice, warning, error,\n\
\x20                   critical or off (overrides LOG_LEVEL in the config)\n\
\x20 --genkey          Generate a CURVE keypair and print it, then exit\n\
\x20 --init-config     Create the config if it does not exist, then exit. Needs\n\
\x20                   --server-host. An existing config is never changed.\n\
\x20 --server-host <h> With --init-config: host name or IP address of the server\n\
\x20                   (the agent uses ports 5555 and 5556 on it)\n\
\x20 --enrollment-token <t> With --init-config: the enrollment token of the tenant\n\
\x20                   to join (an admin sees it on the dashboard's Agents page)\n\
\x20 --service         Run under Windows Service Control Manager\n\
\x20 --service-name <n> Service name (default: TheWatcherAgent)\n\
\x20 --install-service Install the Windows service and exit\n\
\x20 --uninstall-service Remove the Windows service and exit\n\
\x20 --version         Print the version and exit\n\
\x20 --help            Show this help\n"
    )
}

/// The `--version` output.
pub fn version_line() -> String {
    format!("TheWatcherAgent {VERSION}\n")
}

/// The `--genkey` output: the public key line, then the secret key line.
pub fn genkey_text(keys: &CurveKeyPair) -> String {
    format!(
        "public_key: {}\nsecret_key: {}\n",
        keys.public_key_z85, keys.secret_key_z85
    )
}
