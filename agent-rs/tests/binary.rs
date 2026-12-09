//! Behaviour of the `TheWatcherAgent` executable for the commands that finish
//! before a config is read: output, exit status and side effects. Commands that
//! need a config (`--init-config`, a normal run) are covered with the config
//! module's own tests. Nothing here touches the Windows Service Control Manager.

use std::path::Path;
use std::process::{Command, Output};

use regex::Regex;
use thewatcher_agent::cli::usage;

const AGENT: &str = env!("CARGO_BIN_EXE_TheWatcherAgent");

fn run(args: &[&str]) -> Output {
    Command::new(AGENT).args(args).output().expect("run the agent")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn entries(directory: &Path) -> Vec<String> {
    std::fs::read_dir(directory)
        .expect("read dir")
        .map(|entry| entry.expect("entry").file_name().to_string_lossy().into_owned())
        .collect()
}

#[test]
fn given_help_when_run_then_the_usage_is_printed_and_the_status_is_zero() {
    // GIVEN --help
    // WHEN the agent runs
    let output = run(&["--help"]);
    // THEN the usage names the program as invoked, and the status is 0
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(stdout(&output), usage(AGENT));
    assert!(stderr(&output).is_empty());
}

#[test]
fn given_version_when_run_then_the_agent_name_and_version_are_printed() {
    // GIVEN --version
    // WHEN the agent runs
    let output = run(&["--version"]);
    // THEN the line is `TheWatcherAgent <version>`
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(
        stdout(&output),
        format!("TheWatcherAgent {}\n", thewatcher::version::VERSION)
    );
}

#[test]
fn given_genkey_when_run_then_a_labelled_curve_key_pair_is_printed() {
    // GIVEN --genkey
    // WHEN the agent runs twice
    let first = stdout(&run(&["--genkey"]));
    let second = stdout(&run(&["--genkey"]));
    // THEN each prints a 40-character z85 public and secret key, and they differ
    let layout = Regex::new(r"^public_key: \S{40}\nsecret_key: \S{40}\n$").expect("regex");
    assert!(layout.is_match(&first), "{first:?}");
    assert!(layout.is_match(&second), "{second:?}");
    assert_ne!(first, second);
}

#[test]
fn given_an_unknown_argument_when_run_then_the_message_and_usage_are_printed_and_the_status_is_one() {
    // GIVEN an unknown argument
    // WHEN the agent runs
    let output = run(&["--bogus"]);
    // THEN the error is on stderr, the usage on stdout, and the status is 1
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(stderr(&output), "Unknown argument: --bogus\n");
    assert_eq!(stdout(&output), usage(AGENT));
}

#[test]
fn given_a_server_host_without_init_config_when_run_then_it_is_refused_with_status_one() {
    // GIVEN --server-host without --init-config
    // WHEN the agent runs
    let output = run(&["--server-host", "monitor"]);
    // THEN the C++ message is on stderr and nothing is on stdout
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        stderr(&output),
        "--server-host and --enrollment-token can only be used with --init-config\n"
    );
    assert!(stdout(&output).is_empty());
}

#[test]
fn given_init_config_without_a_host_when_run_then_it_is_refused_and_nothing_is_written() {
    // GIVEN --init-config with a config path in an empty directory but no host
    let dir = tempfile::tempdir().expect("tempdir");
    let config = dir.path().join("TheWatcherAgent.conf");
    // WHEN the agent runs
    let output = run(&["--init-config", "--config", config.to_str().expect("utf-8")]);
    // THEN the status is 1, the message is on stderr and the directory is still empty
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(stderr(&output), "--init-config needs --server-host <host>\n");
    assert!(entries(dir.path()).is_empty());
}

#[test]
fn given_a_bad_log_level_when_run_then_it_is_refused_before_anything_is_written() {
    // GIVEN --log-level with a name that is not a level
    let dir = tempfile::tempdir().expect("tempdir");
    let config = dir.path().join("TheWatcherAgent.conf");
    // WHEN the agent runs
    let output = run(&["--log-level", "loud", "--config", config.to_str().expect("utf-8")]);
    // THEN the status is 1, the message names the level, and no log or config exists
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(stderr(&output), "Unknown log level: loud\n");
    assert!(entries(dir.path()).is_empty());
}

#[cfg(not(windows))]
#[test]
fn given_install_service_off_windows_when_run_then_it_says_so_and_returns_one() {
    // GIVEN --install-service on a platform without a Service Control Manager
    let dir = tempfile::tempdir().expect("tempdir");
    let config = dir.path().join("TheWatcherAgent.conf");
    // WHEN the agent runs
    let output = run(&["--install-service", "--config", config.to_str().expect("utf-8")]);
    // THEN the C++ message is on stderr, the status is 1 and no config was created
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        stderr(&output),
        "Windows service installation is only available on Windows.\n"
    );
    assert!(!config.exists());
    // AND the log file beside the config was opened first, as the C++ agent does
    assert_eq!(entries(dir.path()), vec!["TheWatcherAgent.log".to_string()]);
}

#[cfg(not(windows))]
#[test]
fn given_uninstall_service_off_windows_when_run_then_it_says_so_and_returns_one() {
    // GIVEN --uninstall-service on a platform without a Service Control Manager
    let dir = tempfile::tempdir().expect("tempdir");
    let config = dir.path().join("TheWatcherAgent.conf");
    // WHEN the agent runs
    let output = run(&["--uninstall-service", "--config", config.to_str().expect("utf-8")]);
    // THEN the C++ message is on stderr and the status is 1
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        stderr(&output),
        "Windows service uninstallation is only available on Windows.\n"
    );
}
