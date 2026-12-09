//! Server config file permission tests (SEC-15; port of
//! `server_tests/server_config_permissions_test.cpp`).
//!
//! `ServerConfig::save` writes SERVER_SECRET_KEY and the Postgres DSN; the file
//! must be owner-only and a failed or interrupted save must never leave the
//! previous config truncated. Permission assertions are POSIX-only: on Windows
//! the config directory ACL is the control point (see SEC-45).
//!
//! These tests also run as root (which bypasses permission enforcement), so
//! they check mode BITS and use failure injection that does not depend on
//! permission denial.

use std::fs;
use std::path::Path;

use thewatcher_server::config::ServerConfig;

fn scratch() -> tempfile::TempDir {
    tempfile::tempdir().expect("a temporary directory")
}

/// True when `dir` holds an entry whose name contains ".tmp".
fn has_temp_leftovers(dir: &Path) -> bool {
    fs::read_dir(dir)
        .expect("read the directory")
        .any(|entry| entry.expect("entry").file_name().to_string_lossy().contains(".tmp"))
}

#[cfg(unix)]
fn mode_bits(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path).expect("metadata").permissions().mode() & 0o777
}

#[cfg(unix)]
#[test]
fn given_a_fresh_config_path_when_a_config_with_a_secret_is_saved_then_the_file_has_mode_0600() {
    // GIVEN a fresh config path
    let scratch = scratch();
    let path = scratch.path().join("perm-test.conf");

    // WHEN a config holding a server secret is saved
    let cfg = ServerConfig {
        server_secret_key: "secret-key-material".to_string(),
        ..ServerConfig::default()
    };
    cfg.save(&path).expect("save");

    // THEN the file exists with mode 0600
    assert!(path.exists());
    assert_eq!(mode_bits(&path), 0o600);
}

#[test]
fn given_a_fresh_config_path_when_a_config_with_a_secret_is_saved_then_the_secret_was_written() {
    // GIVEN a fresh config path
    let scratch = scratch();
    let path = scratch.path().join("perm-test.conf");

    // WHEN a config holding a server secret is saved
    let cfg = ServerConfig {
        server_secret_key: "secret-key-material".to_string(),
        ..ServerConfig::default()
    };
    cfg.save(&path).expect("save");

    // THEN the secret was written
    assert!(
        fs::read_to_string(&path)
            .expect("read")
            .contains("SERVER_SECRET_KEY=secret-key-material")
    );
}

#[test]
fn given_an_existing_config_saved_twice_when_the_directory_is_listed_then_no_temporary_files_remain() {
    // GIVEN a directory with an existing config that is saved twice
    let scratch = scratch();
    let path = scratch.path().join("server.conf");
    let mut cfg = ServerConfig {
        api_port: 1111,
        ..ServerConfig::default()
    };
    cfg.save(&path).expect("save");
    cfg.api_port = 2222;
    cfg.save(&path).expect("save");

    // THEN only the config file remains and holds the latest values
    assert!(!has_temp_leftovers(scratch.path()));
    assert!(fs::read_to_string(&path).expect("read").contains("API_PORT=2222"));
    assert_eq!(fs::read_dir(scratch.path()).expect("list").count(), 1);
}

#[cfg(unix)]
#[test]
fn given_an_existing_0755_directory_when_a_config_is_saved_inside_it_then_the_directory_keeps_its_mode() {
    use std::os::unix::fs::PermissionsExt;

    // GIVEN an existing shared-style directory with mode 0755
    let scratch = scratch();
    let shared = scratch.path().join("shared");
    fs::create_dir(&shared).expect("mkdir");
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o755)).expect("chmod");
    assert_eq!(mode_bits(&shared), 0o755);

    // WHEN a config is saved directly inside it
    ServerConfig::default().save(&shared.join("server.conf")).expect("save");

    // THEN the directory keeps its mode and the file is still 0600
    assert_eq!(mode_bits(&shared), 0o755);
    assert_eq!(mode_bits(&shared.join("server.conf")), 0o600);
}

#[cfg(unix)]
#[test]
fn given_missing_parent_directories_when_a_config_is_saved_then_every_directory_it_created_is_0700() {
    use std::os::unix::fs::PermissionsExt;

    // GIVEN a config path whose parent directories do not exist
    let scratch = scratch();
    // Widen the scratch root so we can tell it was left alone.
    fs::set_permissions(scratch.path(), fs::Permissions::from_mode(0o750)).expect("chmod");
    let outer = scratch.path().join("etc-thewatcher");
    let inner = outer.join("nested");
    let path = inner.join("server.conf");

    // WHEN the config is saved
    ServerConfig::default().save(&path).expect("save");

    // THEN every directory save() created is mode 0700
    assert!(outer.is_dir());
    assert!(inner.is_dir());
    assert_eq!(mode_bits(&outer), 0o700);
    assert_eq!(mode_bits(&inner), 0o700);
}

#[cfg(unix)]
#[test]
fn given_missing_parent_directories_when_a_config_is_saved_then_the_pre_existing_parent_is_unchanged() {
    use std::os::unix::fs::PermissionsExt;

    // GIVEN a config path whose parent directories do not exist, below a 0750 directory
    let scratch = scratch();
    fs::set_permissions(scratch.path(), fs::Permissions::from_mode(0o750)).expect("chmod");
    let path = scratch.path().join("etc-thewatcher").join("nested").join("server.conf");

    // WHEN the config is saved
    ServerConfig::default().save(&path).expect("save");

    // THEN the pre-existing parent directory is unchanged
    assert_eq!(mode_bits(scratch.path()), 0o750);
}

#[cfg(unix)]
#[test]
fn given_missing_parent_directories_when_a_config_is_saved_then_the_file_is_0600() {
    // GIVEN a config path whose parent directories do not exist
    let scratch = scratch();
    let path = scratch.path().join("etc-thewatcher").join("nested").join("server.conf");

    // WHEN the config is saved
    ServerConfig::default().save(&path).expect("save");

    // THEN the file is mode 0600
    assert_eq!(mode_bits(&path), 0o600);
}

#[test]
fn given_missing_parent_directories_when_a_config_is_saved_then_they_are_created_and_the_file_written() {
    // GIVEN a config path whose parent directories do not exist (every platform)
    let scratch = scratch();
    let path = scratch.path().join("a").join("b").join("server.conf");

    // WHEN the config is saved
    ServerConfig::default().save(&path).expect("save");

    // THEN the file exists
    assert!(path.is_file());
}

/// A config path occupied by a non-empty directory: renaming a file over it
/// fails, even for root, so a save fails after the temporary file was written.
fn occupied_by_directory(scratch: &Path) -> (std::path::PathBuf, std::path::PathBuf) {
    let path = scratch.join("server.conf");
    fs::create_dir(&path).expect("mkdir");
    let sentinel = path.join("sentinel.txt");
    fs::write(&sentinel, "previous-state").expect("write");
    (path, sentinel)
}

#[test]
fn given_a_config_path_occupied_by_a_directory_when_save_fails_then_it_errors_and_the_existing_content_is_untouched() {
    // GIVEN a config path occupied by a non-empty directory
    let scratch = scratch();
    let (path, sentinel) = occupied_by_directory(scratch.path());

    // WHEN save fails
    let broken = ServerConfig {
        api_port: 99999,
        server_secret_key: "must-not-leak".to_string(),
        ..ServerConfig::default()
    };
    let result = broken.save(&path);

    // THEN it errors and the existing content is untouched
    assert!(result.is_err());
    assert!(path.is_dir());
    assert_eq!(fs::read_to_string(&sentinel).expect("read"), "previous-state");
}

#[test]
fn given_a_config_path_occupied_by_a_directory_when_save_fails_then_no_temporary_files_are_left_in_the_parent_directory()
 {
    // GIVEN a config path occupied by a non-empty directory
    let scratch = scratch();
    let (path, _sentinel) = occupied_by_directory(scratch.path());

    // WHEN save fails
    let result = ServerConfig::default().save(&path);

    // THEN no temporary files are left in the parent directory
    assert!(result.is_err());
    assert!(!has_temp_leftovers(scratch.path()));
}

#[test]
fn given_a_path_ending_in_a_separator_when_saved_then_it_is_refused_as_an_invalid_path() {
    // GIVEN a config path with no file name
    let scratch = scratch();
    let path = scratch.path().join("dir").join("");

    // WHEN a config is saved there
    let result = ServerConfig::default().save(&path);

    // THEN it is refused naming the path
    let message = result.expect_err("refused").to_string();
    assert!(message.starts_with("Invalid server config path: "), "{message}");
}
