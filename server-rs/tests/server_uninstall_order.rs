//! Startup ordering of TheWatcherServer: `--uninstall-service` needs no
//! config, so it must run before the config directory is validated. A machine
//! with a loose legacy config directory (or none) must still be able to remove
//! the service, while a normal start and `--install-service` keep refusing
//! such a directory. Port of `server_tests/server_uninstall_order_test.cpp`.
//!
//! Runs the real server executable.

use std::path::{Path, PathBuf};
use std::process::Command;

/// A directory that other users can write to.
fn make_loose_directory(dir: &Path) -> PathBuf {
    std::fs::create_dir_all(dir).expect("create the directory");
    #[cfg(windows)]
    {
        // Grant the built-in Users group write access.
        let status = Command::new("icacls")
            .arg(dir)
            .args(["/grant", "*S-1-5-32-545:(OI)(CI)W"])
            .output()
            .expect("run icacls")
            .status;
        assert!(status.success(), "icacls failed: {status}");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o777)).expect("chmod 0777");
    }
    dir.to_path_buf()
}

/// Runs the server with `arguments` and returns what it printed (stdout and
/// stderr). The exit status is not asserted on: the scenarios judge what the
/// server printed, and removing or installing a service this test never
/// created may fail for reasons of its own. It is returned for the message of
/// the assertion that follows.
fn run_server(arguments: &[&str], config: &Path) -> (String, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_TheWatcherServer"))
        .args(arguments)
        .arg("--config")
        .arg(config)
        .output()
        .expect("run the server executable");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    (text, format!("exit status {}", output.status))
}

struct Scratch {
    _dir: tempfile::TempDir,
    config: PathBuf,
}

/// A config path inside a directory that other users can write to.
fn config_in_a_loose_directory() -> Scratch {
    let dir = tempfile::Builder::new()
        .prefix("thewatcher-uninstall-order-")
        .tempdir()
        .expect("scratch directory");
    let loose = make_loose_directory(&dir.path().join("loose"));
    let config = loose.join("TheWatcherServer.conf");
    Scratch { _dir: dir, config }
}

#[test]
fn given_a_config_in_a_loose_directory_when_the_server_is_run_with_uninstall_service_then_it_is_not_stopped_by_the_private_directory_check()
 {
    // GIVEN a config path inside a directory that other users can write to
    let scratch = config_in_a_loose_directory();

    // WHEN the server is run with --uninstall-service
    let (text, status) = run_server(
        &["--uninstall-service", "--service-name", "thewatcher-order-probe"],
        &scratch.config,
    );

    // THEN it is not stopped by the private-directory check
    assert!(!text.contains("is not private"), "{status}: {text}");
}

#[test]
fn given_a_config_in_a_loose_directory_when_the_server_is_run_with_uninstall_service_then_it_creates_nothing_in_the_config_directory()
 {
    // GIVEN a config path inside a directory that other users can write to
    let scratch = config_in_a_loose_directory();

    // WHEN the server is run with --uninstall-service
    let (text, status) = run_server(
        &["--uninstall-service", "--service-name", "thewatcher-order-probe"],
        &scratch.config,
    );

    // THEN it creates nothing in the config directory
    assert!(!scratch.config.exists(), "{status}: {text}");
}

#[test]
fn given_a_config_in_a_loose_directory_when_the_server_is_run_with_install_service_then_it_still_refuses_the_directory()
{
    // GIVEN a config path inside a directory that other users can write to
    let scratch = config_in_a_loose_directory();

    // WHEN the server is run with --install-service
    let (text, status) = run_server(
        &["--install-service", "--service-name", "thewatcher-order-probe"],
        &scratch.config,
    );

    // THEN it still refuses the directory
    assert!(text.contains("is not private"), "{status}: {text}");
}
