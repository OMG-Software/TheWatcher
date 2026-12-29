//! The process shell: the order of operations of `agent/main.cpp`.
//!
//! Signal handling first, then the command line, the early-exit commands, the
//! config path, logging, the config, the CLI overrides, and finally the agent
//! until a signal, a service stop or the agent's own `DISCONNECT` ends it.
//!
//! Exit status: 0 after a clean stop or a finished early-exit command; 1 for a
//! refused command line, a bad `--log-level`, a failed `--init-config`, a config
//! that cannot be loaded, a failed service command or a fatal error. The SCM and
//! systemd restart only after a non-zero status (ADR-0004).

use std::ffi::OsString;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use thewatcher::config::AgentConfig;
use thewatcher::crypto::generate_curve_keypair;
use thewatcher::log_settings::{LogLevel, LogSettings};
use thewatcher::logging;
use thewatcher::stop::StopSource;
use thewatcher::version::VERSION;

use crate::cli::{self, CliError, EXIT_USAGE, Invocation, Options};
use crate::runtime::{Agent, AgentTimings};
use crate::signals::SignalGuard;

const LOG_FILE_NAME: &str = "TheWatcherAgent.log";
/// How often the main thread looks for a stop or for the agent ending itself.
const STOP_POLL_INTERVAL: Duration = Duration::from_millis(100);

// Output of the commands that print (help, version, keys, errors) must not
// panic when the other end of the pipe is gone.
fn print_out(text: &str) {
    let _ = io::stdout().write_all(text.as_bytes());
}

fn print_err(text: &str) {
    let _ = io::stderr().write_all(text.as_bytes());
}

fn failure(message: &str) -> ExitCode {
    print_err(&format!("{message}\n"));
    ExitCode::from(EXIT_USAGE)
}

/// Runs the agent for `args` (the process arguments, program name first) and
/// returns the process exit status.
pub fn run(args: impl IntoIterator<Item = OsString>) -> ExitCode {
    let stop = StopSource::new();
    // First, so a signal that arrives during startup is not lost. Without the
    // handlers the agent still runs; it just cannot be stopped by a signal.
    let signals = match SignalGuard::register(stop.clone()) {
        Ok(guard) => Some(guard),
        Err(error) => {
            print_err(&format!("Warning: cannot handle stop signals: {error}\n"));
            None
        }
    };

    let mut args = args.into_iter();
    // Only shown in the usage text, so an invalid code unit may be replaced.
    let program = args.next().map_or_else(
        || "TheWatcherAgent".to_string(),
        |program| program.to_string_lossy().into_owned(),
    );
    match cli::parse_args(args) {
        Ok(Invocation::Help) => {
            print_out(&cli::usage(&program));
            ExitCode::SUCCESS
        }
        Ok(Invocation::Version) => {
            print_out(&cli::version_line());
            ExitCode::SUCCESS
        }
        Ok(Invocation::Genkey) => genkey(),
        Ok(Invocation::Run(options)) => run_options(&options, stop, signals),
        Err(error) => refuse(&program, &error),
    }
}

fn refuse(program: &str, error: &CliError) -> ExitCode {
    print_err(&format!("{}\n", error.message()));
    if error.prints_usage() {
        print_out(&cli::usage(program));
    }
    ExitCode::from(EXIT_USAGE)
}

fn genkey() -> ExitCode {
    match generate_curve_keypair() {
        Ok(keys) => {
            print_out(&cli::genkey_text(&keys));
            ExitCode::SUCCESS
        }
        Err(error) => failure(&format!("Cannot generate a key pair: {error}")),
    }
}

fn run_options(options: &Options, stop: StopSource, signals: Option<SignalGuard>) -> ExitCode {
    let config_path = options
        .config_path
        .as_deref()
        .map_or_else(AgentConfig::default_path, PathBuf::from);

    // Package scripts and installers run this on every install and upgrade. It
    // comes before the log file is opened so that a script running as root
    // leaves nothing behind that the service user cannot write.
    if options.init_config {
        return init_config(options, &config_path);
    }

    let log_path = logging::log_path(options.log_dir.as_deref(), &config_path, LOG_FILE_NAME);
    let logger = logging::install();
    let _finish = logger.finish_on_drop();
    logger.set_console_level(LogLevel::Info);
    // Defaults until the config is read; --log-level also applies from here on.
    let mut log_settings = LogSettings::default();
    let cli_level = match options.log_level.as_deref().map(LogLevel::parse).transpose() {
        Ok(level) => level,
        Err(error) => return failure(&error.to_string()),
    };
    if let Some(level) = cli_level {
        log_settings.level = level;
    }
    logger.apply(&log_settings);
    let log_opened = logger.set_log_file_path(&log_path);

    if options.install_service {
        return install_service(options);
    }
    if options.uninstall_service {
        return uninstall_service(&options.service_name);
    }

    log::info!("Starting TheWatcher Agent");
    log::info!("Version: {VERSION}");
    log::info!("Config: {}", config_path.display());
    log::info!("Log: {}", log_path.display());
    if let Err(error) = log_opened {
        // The C++ logger was silent here. The console is the only place left
        // to say that the file is not being written.
        log::warn!("Cannot open the log file {}: {error}", log_path.display());
    }
    log::debug!(
        "Service mode={} install={} uninstall={}",
        u8::from(options.service),
        u8::from(options.install_service),
        u8::from(options.uninstall_service)
    );

    let mut config = match AgentConfig::load_or_create(&config_path) {
        Ok(config) => config,
        Err(error) => {
            logging::critical("run", &format!("Failed to load config: {error}"));
            return ExitCode::from(EXIT_USAGE);
        }
    };

    // The config's log settings take effect now; --log-level still wins.
    log_settings = config.log.clone();
    if let Some(level) = cli_level {
        log_settings.level = level;
    }
    logger.apply(&log_settings);

    apply_overrides(options, &mut config);
    log_config(&config);

    let result = if options.service {
        run_service(options, config, stop, signals)
    } else {
        run_agent(config, &stop, false).map(|()| 0)
    };
    match result {
        Ok(status) => ExitCode::from(status),
        Err(error) => {
            logging::critical("run", &format!("Fatal: {error:#}"));
            ExitCode::from(EXIT_USAGE)
        }
    }
}

fn init_config(options: &Options, config_path: &Path) -> ExitCode {
    // The CLI parser guarantees a host when --init-config is given.
    let host = options.init_server_host.as_deref().unwrap_or_default();
    let token = options.init_enrollment_token.as_deref().unwrap_or_default();
    match AgentConfig::create_installed(config_path, host, token) {
        Ok(created) => {
            let verb = if created {
                "Created "
            } else {
                "Config already exists, left unchanged: "
            };
            print_out(&format!("{verb}{}\n", config_path.display()));
            ExitCode::SUCCESS
        }
        Err(error) => failure(&format!("Cannot create the config: {error}")),
    }
}

/// Issue #150: overrides apply to this process only and are not saved.
fn apply_overrides(options: &Options, config: &mut AgentConfig) {
    if let Some(server) = &options.server {
        log::debug!("Overriding server address from CLI: {server}");
    }
    if let Some(enrollment) = &options.enrollment {
        log::debug!("Overriding enrollment address from CLI: {enrollment}");
    }
    if options.server_key.is_some() {
        log::debug!("Overriding server public key from CLI");
    }
    config.apply_cli_overrides(
        options.server.as_deref().unwrap_or_default(),
        options.enrollment.as_deref().unwrap_or_default(),
        options.server_key.as_deref().unwrap_or_default(),
    );
    if options.insecure {
        // SEC-08: explicit operator opt-in to run without CURVE; without this
        // flag an enrollment reply missing a server key pin is a hard error.
        log::warn!("Insecure mode enabled: the agent may connect without CURVE encryption");
        config.allow_insecure_cli = true;
    }
}

fn log_config(config: &AgentConfig) {
    log::info!("Agent ID: {}", config.agent_id);
    log::info!("Public key: {}", config.agent_public_key);
    log::debug!("Server address: {}", config.server_address);
    log::debug!("Enrollment address: {}", config.enrollment_address);
    log::debug!(
        "Initial collection interval={} heartbeat_interval={} process_limit={}",
        config.collection_interval,
        config.heartbeat_interval,
        config.process_limit
    );
}

/// Starts the agent and waits until a stop is requested (a signal or a
/// service stop) or the agent ends itself (a `DISCONNECT` command, issue #85),
/// then stops it. Dropping the agent joins its threads.
fn run_agent(config: AgentConfig, stop: &StopSource, service: bool) -> anyhow::Result<()> {
    log::debug!("Constructing agent");
    let mut agent = Agent::new(config, AgentTimings::default(), stop.clone())?;
    log::debug!("Starting agent");
    agent.start()?;

    if !service {
        log::info!("Running. Press Ctrl+C to stop.");
    }
    let token = stop.token();
    while !token.wait_for(STOP_POLL_INTERVAL) && !agent.stop_requested() {}

    if !service {
        log::info!("Shutting down...");
    }
    log::debug!("Stopping agent");
    agent.stop();
    // A worker that failed stopped the agent; exit non-zero so the service
    // manager restarts it (ADR-0004).
    match agent.failure() {
        Some(reason) => Err(anyhow::anyhow!("The agent stopped after a failure: {reason}")),
        None => Ok(()),
    }
}

#[cfg(windows)]
fn run_service(
    options: &Options,
    config: AgentConfig,
    stop: StopSource,
    signals: Option<SignalGuard>,
) -> anyhow::Result<u8> {
    log::info!("Starting Windows service mode as {}", options.service_name);
    // The SCM stops a service; console events (a user logging off) must not.
    drop(signals);
    let worker_stop = stop.clone();
    crate::service::run(&options.service_name, stop, move || {
        run_agent(config, &worker_stop, true)
    })
}

#[cfg(not(windows))]
fn run_service(
    options: &Options,
    _config: AgentConfig,
    _stop: StopSource,
    _signals: Option<SignalGuard>,
) -> anyhow::Result<u8> {
    log::info!("Starting Windows service mode as {}", options.service_name);
    print_err("Windows service mode is only available on Windows.\n");
    Ok(1)
}

#[cfg(windows)]
fn install_service(options: &Options) -> ExitCode {
    use crate::service_definition::service_definition;

    let executable = match std::env::current_exe() {
        Ok(path) => path,
        Err(error) => return failure(&format!("Cannot find the agent executable: {error}")),
    };
    // The service starts in the system directory: a relative --config or
    // --log-dir is stored as the absolute path it names here.
    let mut options = options.clone();
    options.config_path = options
        .config_path
        .as_deref()
        .map(crate::service_definition::absolute_path_argument);
    options.log_dir = options
        .log_dir
        .as_deref()
        .map(crate::service_definition::absolute_path_argument);
    let definition = service_definition(&options, &executable.to_string_lossy());
    match crate::service::install(&definition) {
        Ok(status) => ExitCode::from(status),
        Err(error) => failure(&format!("Cannot install the service: {error:#}")),
    }
}

#[cfg(not(windows))]
fn install_service(_options: &Options) -> ExitCode {
    failure("Windows service installation is only available on Windows.")
}

#[cfg(windows)]
fn uninstall_service(name: &str) -> ExitCode {
    match crate::service::uninstall(name) {
        Ok(status) => ExitCode::from(status),
        Err(error) => failure(&format!("Cannot remove the service: {error:#}")),
    }
}

#[cfg(not(windows))]
fn uninstall_service(_name: &str) -> ExitCode {
    failure("Windows service uninstallation is only available on Windows.")
}
