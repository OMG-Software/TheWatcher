//! `AgentConfig::create_installed` (`--init-config`): the config packages and
//! installers create.

use std::fs;
use std::path::{Path, PathBuf};

use tempfile::TempDir;
use thewatcher::config::{AgentConfig, ConfigError};

fn config_path(dir: &TempDir) -> PathBuf {
    dir.path().join("TheWatcherAgent.conf")
}

fn load(path: &Path) -> AgentConfig {
    AgentConfig::load_or_create(path).expect("load")
}

#[test]
fn given_a_clean_directory_when_the_installer_creates_the_config_then_it_has_endpoints_token_and_identity() {
    // GIVEN a clean directory, a server host name and an enrollment token
    let dir = TempDir::new().expect("tempdir");
    let path = config_path(&dir);

    // WHEN the installer creates the config
    let created = AgentConfig::create_installed(&path, "monitor.example.internal", "0123456789abcdef").expect("create");

    // THEN a file exists, with endpoints derived from the host, the token and a fresh identity
    assert!(created);
    assert!(path.is_file());
    let cfg = load(&path);
    assert_eq!(cfg.server_address, "tcp://monitor.example.internal:5555");
    assert_eq!(cfg.enrollment_address, "tcp://monitor.example.internal:5556");
    assert_eq!(cfg.enrollment_token, "0123456789abcdef");
    assert!(!cfg.agent_id.is_empty());
    assert_eq!(cfg.agent_public_key.len(), 40);
    assert_eq!(cfg.agent_secret_key.len(), 40);
}

#[test]
fn given_a_host_and_token_when_the_installer_runs_then_the_file_starts_with_the_host_and_holds_the_token() {
    // GIVEN a clean directory
    let dir = TempDir::new().expect("tempdir");
    let path = config_path(&dir);

    // WHEN created
    AgentConfig::create_installed(&path, "monitor.example.internal", "tok").expect("create");

    // THEN it starts with THEWATCHER_SERVER and holds the token
    let text = fs::read_to_string(&path).expect("read");
    assert!(
        text.starts_with("THEWATCHER_SERVER=monitor.example.internal\n"),
        "{text}"
    );
    assert!(text.contains("\nENROLLMENT_TOKEN=tok\n"));
}

#[test]
fn given_no_token_when_the_installer_creates_the_config_then_no_enrollment_token_line_is_written() {
    // GIVEN a clean directory and a server host but no token
    let dir = TempDir::new().expect("tempdir");
    let path = config_path(&dir);

    // WHEN created
    let created = AgentConfig::create_installed(&path, "monitor.example.internal", "").expect("create");

    // THEN the file exists and has no ENROLLMENT_TOKEN line
    assert!(created);
    let text = fs::read_to_string(&path).expect("read");
    assert!(!text.is_empty());
    assert!(!text.contains("ENROLLMENT_TOKEN"));
}

#[test]
fn given_an_existing_config_when_the_installer_runs_again_then_nothing_is_created_and_the_file_is_byte_identical() {
    // GIVEN an enrolled agent whose config holds the server key it learned (not even valid for loading)
    let dir = TempDir::new().expect("tempdir");
    let path = config_path(&dir);
    let enrolled = b"THEWATCHER_SERVER=old.example.internal\nSERVER_PUBLIC_KEY=pinned\n\xff\xfe binary tail";
    fs::write(&path, enrolled).expect("seed");

    // WHEN the installer asks for the config with another host, even an invalid one
    let created = AgentConfig::create_installed(&path, "other.example.internal", "token").expect("create");
    let invalid = AgentConfig::create_installed(&path, "", "bad\ntoken").expect("existing wins over validation");

    // THEN nothing is created and the bytes are what the agent left
    assert!(!created);
    assert!(!invalid);
    assert_eq!(fs::read(&path).expect("read"), enrolled);
    assert_eq!(fs::read_dir(dir.path()).expect("read_dir").count(), 1);
}

#[test]
fn given_a_directory_at_the_config_path_when_the_installer_runs_then_it_counts_as_existing_and_is_left_alone() {
    // GIVEN a directory where the config would go
    let dir = TempDir::new().expect("tempdir");
    let path = config_path(&dir);
    fs::create_dir(&path).expect("mkdir");

    // WHEN the installer runs
    let created = AgentConfig::create_installed(&path, "monitor.example.internal", "").expect("create");

    // THEN it reports nothing created (std::filesystem::exists is true for a directory)
    assert!(!created);
    assert!(path.is_dir());
}

#[test]
fn given_a_bracketed_ipv6_host_when_the_installer_runs_then_the_endpoints_keep_the_brackets() {
    // GIVEN an IPv6 literal host
    let dir = TempDir::new().expect("tempdir");
    let path = config_path(&dir);

    // WHEN created
    AgentConfig::create_installed(&path, "[2001:db8::10]", "").expect("create");

    // THEN both endpoints keep the brackets
    let cfg = load(&path);
    assert_eq!(cfg.server_address, "tcp://[2001:db8::10]:5555");
    assert_eq!(cfg.enrollment_address, "tcp://[2001:db8::10]:5556");
}

#[test]
fn given_the_supported_address_forms_when_the_installer_runs_then_the_port_is_ignored() {
    for (given, host) in [
        ("tcp://monitor.example.internal:6000", "monitor.example.internal"),
        ("192.0.2.10:5555", "192.0.2.10"),
        ("  monitor  ", "monitor"),
        ("[::1]:9", "[::1]"),
    ] {
        // GIVEN a clean directory
        let dir = TempDir::new().expect("tempdir");
        let path = config_path(&dir);

        // WHEN created with this form
        AgentConfig::create_installed(&path, given, "").expect(given);

        // THEN the host is used with the agent's own ports
        let cfg = load(&path);
        assert_eq!(cfg.server_address, format!("tcp://{host}:5555"), "{given}");
        assert_eq!(cfg.enrollment_address, format!("tcp://{host}:5556"), "{given}");
    }
}

#[test]
fn given_a_path_with_no_file_when_the_installer_runs_then_it_is_an_ordinary_first_install() {
    // GIVEN a config path whose file simply does not exist yet, below a missing directory
    let dir = TempDir::new().expect("tempdir");
    let path = dir
        .path()
        .join("etc")
        .join("thewatcher-agent")
        .join("TheWatcherAgent.conf");

    // WHEN the installer runs
    let created = AgentConfig::create_installed(&path, "monitor.example.internal", "").expect("create");

    // THEN the config and its directory are created
    assert!(created);
    assert!(path.is_file());
}

#[test]
fn given_bad_values_when_the_installer_runs_then_it_is_refused_and_no_file_is_written() {
    let cases: [(&str, &str, &str); 8] = [
        ("", "token", "The server host must not be empty"),
        ("   ", "token", "The server host must not be empty"),
        (
            "evil.example\nALLOW_INSECURE=1",
            "",
            "The server host must not contain spaces or control characters",
        ),
        (
            "monitor example",
            "",
            "The server host must not contain spaces or control characters",
        ),
        (
            "mon\u{7f}itor",
            "",
            "The server host must not contain spaces or control characters",
        ),
        ("2001:db8::10", "", "IPv6"),
        ("[::1", "", "Unterminated"),
        (
            "monitor.example.internal",
            "a\nALLOW_INSECURE=1",
            "Refusing to save config: ENROLLMENT_TOKEN contains a line break",
        ),
    ];
    for (host, token, message) in cases {
        // GIVEN a clean directory
        let dir = TempDir::new().expect("tempdir");
        let path = config_path(&dir);

        // WHEN the installer is given a value that would corrupt the config
        let error = AgentConfig::create_installed(&path, host, token).expect_err(host);

        // THEN it is refused with a clear message and nothing is written
        assert!(error.to_string().contains(message), "{host:?}: {error}");
        assert!(!path.exists(), "{host:?}");
        assert_eq!(fs::read_dir(dir.path()).expect("read_dir").count(), 0);
    }
}

#[test]
fn given_bad_values_when_the_installer_runs_then_host_errors_are_invalid_and_the_token_error_is_io() {
    let dir = TempDir::new().expect("tempdir");
    let path = config_path(&dir);

    // GIVEN/WHEN a bad host THEN it is an invalid-argument error
    assert!(matches!(
        AgentConfig::create_installed(&path, "a b", ""),
        Err(ConfigError::Invalid(_))
    ));
    // GIVEN/WHEN a bad token THEN it is a runtime error, as in C++
    assert!(matches!(
        AgentConfig::create_installed(&path, "host", "a\rb"),
        Err(ConfigError::Io(_))
    ));
}

#[test]
fn given_a_host_that_names_no_host_when_the_installer_runs_then_it_is_refused_instead_of_guessing_loopback() {
    for address in [":5555", "tcp://", "tcp://:5555", "  :5555  "] {
        // GIVEN a clean directory
        let dir = TempDir::new().expect("tempdir");
        let path = config_path(&dir);

        // WHEN the address is only a port, only a scheme, or both
        let result = AgentConfig::create_installed(&path, address, "");

        // THEN it is refused and no file is written
        assert!(
            matches!(result, Err(ConfigError::Invalid(_))),
            "{address:?}: {result:?}"
        );
        assert!(!path.exists());
    }
}

#[test]
fn given_a_config_path_that_cannot_be_inspected_when_the_installer_runs_then_it_refuses_to_guess() {
    // GIVEN a config path that is a symbolic link to itself: following it never ends, so
    // stat fails with a loop error rather than "no such file". Creating a config there could
    // overwrite one that exists, and the config holds the agent's identity.
    let dir = TempDir::new().expect("tempdir");
    let path = config_path(&dir);
    if !make_self_link(&path) {
        eprintln!("skipped: this host cannot create symbolic links");
        return;
    }

    // WHEN the installer runs
    let error = AgentConfig::create_installed(&path, "monitor.example.internal", "").expect_err("must refuse");

    // THEN the message says the path could not be inspected, and the link is still there
    assert!(matches!(error, ConfigError::Io(_)));
    assert!(error.to_string().contains("Cannot inspect"), "{error}");
    assert!(fs::symlink_metadata(&path).expect("lstat").file_type().is_symlink());
}

#[cfg(unix)]
fn make_self_link(path: &Path) -> bool {
    std::os::unix::fs::symlink(path.file_name().expect("name"), path).is_ok()
}

#[cfg(windows)]
fn make_self_link(path: &Path) -> bool {
    std::os::windows::fs::symlink_file(path.file_name().expect("name"), path).is_ok()
}
