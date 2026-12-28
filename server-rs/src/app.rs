//! The process shell: the order of operations of `server/main.cpp`.
//!
//! Signal handling first, then the command line, the early-exit commands
//! (`--help`, `--version`, `--genkey`, `--uninstall-service`,
//! `--print-enrollment-token`), the config
//! path and its private directory, `--init-config`, logging,
//! `--install-service`, the config, and finally the server until a signal, a
//! service stop or a failure ends it.
//!
//! Exit status: 0 after a clean stop or a finished early-exit command; 1 for
//! a refused command line, a bad `--log-level`, a failed `--init-config` or
//! `--print-enrollment-token`, a
//! config that cannot be loaded, a server that does not start or died, a
//! failed service command or a fatal error. The SCM and systemd restart only
//! after a non-zero status (ADR-0004).

use std::ffi::OsString;
use std::io::{self, Write};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use thewatcher::crypto::generate_curve_keypair;
use thewatcher::log_settings::{LogLevel, LogSettings};
use thewatcher::logging;
use thewatcher::stop::StopSource;
use thewatcher_host::signals::SignalGuard;

use crate::cli::{self, CliError, EXIT_FAILURE, Invocation, Options};
use crate::config::ServerConfig;
use crate::initial_password;
use crate::server::Server;
use crate::server::startup_signal::StartupSignal;

/// How often the main thread looks for a stop or for the server dying.
const STOP_POLL_INTERVAL: Duration = Duration::from_millis(200);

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
    ExitCode::from(EXIT_FAILURE)
}

/// Runs the server for `args` (the process arguments, program name first) and
/// returns the process exit status.
pub fn run(args: impl IntoIterator<Item = OsString>) -> ExitCode {
    let stop = StopSource::new();
    // First, so a signal that arrives during startup is not lost. Without the
    // handlers the server still runs; it just cannot be stopped by a signal.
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
        || "TheWatcherServer".to_string(),
        |program| program.to_string_lossy().into_owned(),
    );
    match cli::parse_args(args) {
        Ok(Invocation::Help) => {
            print_out(&cli::usage(&program));
            ExitCode::SUCCESS
        }
        Ok(Invocation::Version) => {
            print_out(&cli::version_text());
            ExitCode::SUCCESS
        }
        Ok(Invocation::Genkey) => genkey(),
        // Removing the service needs no config: handled before the config path
        // is resolved or its directory validated, so a machine with a loose or
        // missing config directory can still uninstall. Logs to the console only.
        Ok(Invocation::UninstallService { service_name }) => {
            logging::install().set_console_level(LogLevel::Info);
            uninstall_service(&service_name)
        }
        // Reads only, and prints nothing but the token on standard output, so
        // no logger is installed: the console log is standard output too.
        Ok(Invocation::PrintEnrollmentToken { config_path }) => print_enrollment_token(config_path.as_deref()),
        Ok(Invocation::Run(options)) => run_options(&options, &stop, signals),
        Err(error) => refuse(&program, &error),
    }
}

fn refuse(program: &str, error: &CliError) -> ExitCode {
    print_err(&format!("{}\n", error.message()));
    if error.prints_usage() {
        print_out(&cli::usage(program));
    }
    ExitCode::from(EXIT_FAILURE)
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

fn print_enrollment_token(config_path: Option<&str>) -> ExitCode {
    let printed = cli::config_path_or_default(config_path).and_then(|path| cli::print_enrollment_token(&path));
    match printed {
        Ok(line) => {
            print_out(&line);
            ExitCode::SUCCESS
        }
        Err(error) => refuse("", &error),
    }
}

fn run_options(options: &Options, stop: &StopSource, signals: Option<SignalGuard>) -> ExitCode {
    let config_path = match cli::config_path(options) {
        Ok(path) => path,
        Err(error) => return refuse("", &error),
    };
    // The config holds the CURVE secret key and DB_PATH: refuse to start when
    // another user could replace it (or create the directory first). A missing
    // directory is created private. Runs before the log file is opened because
    // the log lives in the same directory unless --log-dir names another.
    if let Err(error) = cli::prepare_config_directory(&config_path) {
        return refuse("", &error);
    }
    // Package scripts and installers run this on every install and upgrade. It
    // comes before the log file is opened so that a script running as root
    // leaves nothing behind that the service user cannot write.
    if options.init_config {
        return match cli::init_config(&config_path, options.init_db_path.as_deref()) {
            Ok(line) => {
                print_out(&line);
                ExitCode::SUCCESS
            }
            Err(error) => refuse("", &error),
        };
    }

    let log_path = cli::log_path(options, &config_path);
    let logger = logging::install();
    let _finish = logger.finish_on_drop();
    logger.set_console_level(LogLevel::Info);
    // Defaults until the config is read; --log-level also applies from here on.
    let log_settings = match cli::effective_log_settings(LogSettings::default(), options.log_level.as_deref()) {
        Ok(settings) => settings,
        Err(error) => return refuse("", &error),
    };
    logger.apply(&log_settings);
    let log_opened = logger.set_log_file_path(&log_path);

    if options.install_service {
        return install_service(options);
    }

    log::info!("Starting TheWatcher Server");
    log::info!("Config: {}", config_path.display());
    log::info!("Log: {}", log_path.display());
    if let Err(error) = log_opened {
        // The C++ logger was silent here. The console is the only place left
        // to say that the file is not being written.
        log::warn!("Cannot open the log file {}: {error}", log_path.display());
    }
    log::debug!(
        "Service mode={} install={} uninstall=0",
        u8::from(options.service),
        u8::from(options.install_service)
    );

    let config = match ServerConfig::load_or_create(&config_path) {
        Ok(config) => config,
        Err(error) => {
            logging::critical("run", &format!("Failed to load config: {error}"));
            return ExitCode::from(EXIT_FAILURE);
        }
    };

    // The config's log settings take effect now; --log-level still wins.
    match cli::effective_log_settings(config.log.clone(), options.log_level.as_deref()) {
        Ok(settings) => logger.apply(&settings),
        Err(error) => return refuse("", &error),
    }

    log::info!("Public key: {}", config.server_public_key);
    log::debug!(
        "Server bind={} enrollment={} api={}:{} db_type={} db_path={} offline_after_seconds={}",
        config.bind_address,
        config.enrollment_address,
        config.api_host,
        config.api_port,
        config.db_type,
        config.db_path,
        config.offline_after_seconds
    );

    // The built-in admin's first password is kept beside the config (ADR-0016).
    let initial_password_file = initial_password::path_beside_config(&config_path);
    let result = if options.service {
        run_service(options, config, initial_password_file, stop, signals)
    } else {
        run_console(config, &initial_password_file, stop, signals)
    };
    match result {
        Ok(status) => ExitCode::from(status),
        Err(error) => {
            logging::critical("run", &format!("Fatal: {error:#}"));
            ExitCode::from(EXIT_FAILURE)
        }
    }
}

/// What the server thread leaves behind for the main thread.
#[derive(Default)]
struct WorkerOutcome {
    failed: AtomicBool,
    message: Mutex<Option<String>>,
}

impl WorkerOutcome {
    fn fail(&self, message: String) {
        *self.message.lock().unwrap_or_else(PoisonError::into_inner) = Some(message);
        self.failed.store(true, Ordering::SeqCst);
    }

    fn message(&self) -> Option<String> {
        self.message.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }
}

/// Runs the server on a worker thread so the main thread can wait for the
/// stop signal without blocking, as `main.cpp` does. Returns the exit status.
/// `_signals` is held until the server has stopped: its handlers are what
/// turn Ctrl-C or SIGTERM into `stop`.
fn run_console(
    config: ServerConfig,
    initial_password_file: &Path,
    stop: &StopSource,
    _signals: Option<SignalGuard>,
) -> anyhow::Result<u8> {
    let server = Server::new(config, initial_password_file)?;
    let startup = StartupSignal::new();
    let outcome = WorkerOutcome::default();

    let status = std::thread::scope(|scope| {
        scope.spawn(|| {
            // A panic in the loop must end the process with a failure, not
            // leave the main thread waiting for ever.
            match catch_unwind(AssertUnwindSafe(|| server.run(Some(&startup)))) {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    startup.fail(&format!("{error}"));
                    outcome.fail(error.to_string());
                }
                Err(_) => {
                    startup.fail(&"unknown startup failure");
                    outcome.fail("unknown worker error".to_string());
                }
            }
        });

        let started = startup.wait();
        if !started.started {
            // The worker has already returned (or is about to): nothing to stop.
            server.stop();
            logging::critical("run", &format!("Startup failed: {}", started.message));
            return u8::from(true);
        }

        log::info!("Running. Press Ctrl+C to stop.");
        let token = stop.token();
        while !outcome.failed.load(Ordering::SeqCst) {
            if token.wait_for(STOP_POLL_INTERVAL) {
                break;
            }
        }

        if outcome.failed.load(Ordering::SeqCst) {
            match outcome.message() {
                Some(message) if message != "unknown worker error" => {
                    logging::critical("run", &format!("Stopped after worker error: {message}"));
                }
                _ => logging::critical("run", "Stopped after unknown worker error"),
            }
        }

        log::info!("Shutting down...");
        server.stop();
        // The scope joins the worker. A worker that died is a failure,
        // whatever the supervisor does next.
        u8::from(outcome.failed.load(Ordering::SeqCst))
    });
    Ok(status)
}

/// Runs the server until `stop` is requested, then returns. Used by the
/// Windows service worker, which has no startup handshake to report.
#[cfg_attr(not(windows), allow(dead_code))]
fn run_until_stopped(config: ServerConfig, initial_password_file: &Path, stop: &StopSource) -> anyhow::Result<()> {
    log::debug!("Service worker constructing server");
    let server = Server::new(config, initial_password_file)?;
    let finished = AtomicBool::new(false);
    std::thread::scope(|scope| {
        // The SCM requests the stop on its own thread, possibly before the
        // server was built; the stop source keeps that request.
        scope.spawn(|| {
            let token = stop.token();
            while !finished.load(Ordering::SeqCst) {
                if token.wait_for(Duration::from_millis(100)) {
                    log::debug!("Service stop callback received");
                    server.stop();
                    break;
                }
            }
        });
        log::debug!("Service worker running server");
        let result = server.run(None);
        finished.store(true, Ordering::SeqCst);
        result
    })
}

#[cfg(windows)]
fn run_service(
    options: &Options,
    config: ServerConfig,
    initial_password_file: PathBuf,
    stop: &StopSource,
    signals: Option<SignalGuard>,
) -> anyhow::Result<u8> {
    log::info!("Starting Windows service mode as {}", options.service_name);
    // The SCM stops a service; console events (a user logging off) must not.
    drop(signals);
    let worker_stop = stop.clone();
    thewatcher_host::service::run(&options.service_name, stop.clone(), move || {
        run_until_stopped(config, &initial_password_file, &worker_stop)
    })
}

#[cfg(not(windows))]
fn run_service(
    options: &Options,
    _config: ServerConfig,
    _initial_password_file: PathBuf,
    _stop: &StopSource,
    _signals: Option<SignalGuard>,
) -> anyhow::Result<u8> {
    log::info!("Starting Windows service mode as {}", options.service_name);
    print_err("Windows service mode is only available on Windows.\n");
    Ok(EXIT_FAILURE)
}

#[cfg(windows)]
fn install_service(options: &Options) -> ExitCode {
    let executable = match std::env::current_exe() {
        Ok(path) => path,
        Err(error) => return failure(&format!("Cannot find the server executable: {error}")),
    };
    // The service starts in the system directory: a relative --config or
    // --log-dir is stored as the absolute path it names here.
    let mut options = options.clone();
    options.config_path = options
        .config_path
        .as_deref()
        .map(thewatcher_host::service_definition::absolute_path_argument);
    options.log_dir = options
        .log_dir
        .as_deref()
        .map(thewatcher_host::service_definition::absolute_path_argument);
    let definition = cli::service_definition(&options, &executable.to_string_lossy());
    match thewatcher_host::service::install(&definition) {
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
    match thewatcher_host::service::uninstall(name) {
        Ok(status) => ExitCode::from(status),
        Err(error) => failure(&format!("Cannot remove the service: {error:#}")),
    }
}

#[cfg(not(windows))]
fn uninstall_service(_name: &str) -> ExitCode {
    failure("Windows service uninstallation is only available on Windows.")
}
