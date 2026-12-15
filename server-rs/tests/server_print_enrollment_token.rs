//! `TheWatcherServer --print-enrollment-token` (ADR-0021): headless installs
//! and the release smoke tests read the global tenant's enrollment token with
//! it, so it prints exactly the token, and it reads only: it never creates a
//! config, a database or a schema.
//!
//! Runs the real server executable.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};

use thewatcher_server::access::GLOBAL_TENANT_ID;
use thewatcher_server::config::ServerConfig;
use thewatcher_server::config::private_directory::create_private_directory_level;
use thewatcher_server::store::{UNSET_DATABASE, make_store};

/// A private directory, as the command demands of a config's directory: the
/// user's temporary directory may be writable by others, so it is made where
/// the private-directory tests make theirs.
struct PrivateScratch {
    root: PathBuf,
}

impl PrivateScratch {
    fn new() -> Self {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let name = format!(
            "thewatcher-print-token-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        );
        let root = scratch_base().join(name);
        create_private_directory_level(&root).expect("create a private scratch directory");
        Self { root }
    }

    fn path(&self) -> &Path {
        &self.root
    }
}

impl Drop for PrivateScratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

#[cfg(windows)]
fn scratch_base() -> PathBuf {
    PathBuf::from(std::env::var_os("PROGRAMDATA").expect("PROGRAMDATA is set"))
}

#[cfg(unix)]
fn scratch_base() -> PathBuf {
    // SAFETY: geteuid has no arguments and cannot fail.
    if unsafe { libc::geteuid() } == 0 {
        return std::env::temp_dir();
    }
    PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
}

fn print_token(config: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_TheWatcherServer"))
        .arg("--print-enrollment-token")
        .arg("--config")
        .arg(config)
        .output()
        .expect("run the server executable")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// A config the installer made in a private scratch directory, with its
/// database beside it (not created).
struct Install {
    dir: PrivateScratch,
    config: PathBuf,
    database: PathBuf,
}

fn installed_config() -> Install {
    let dir = PrivateScratch::new();
    let config = dir.path().join("TheWatcherServer.conf");
    let database = dir.path().join("thewatcher.db");
    let database_text = database.to_string_lossy().into_owned();
    assert!(ServerConfig::create_installed_default(&config, &database_text).expect("create the config"));
    Install { dir, config, database }
}

#[test]
fn given_an_installed_server_whose_database_is_set_up_when_the_token_is_printed_then_stdout_is_exactly_the_global_token()
 {
    // GIVEN an installed config, and its database as a server set it up
    let install = installed_config();
    let store = make_store("sqlite", &install.database.to_string_lossy(), &|| {
        Ok("first".to_string())
    })
    .expect("set up the database");
    let token = store
        .get_enrollment_token(GLOBAL_TENANT_ID)
        .expect("read")
        .expect("the global tenant has a token")
        .token;
    drop(store);

    // WHEN --print-enrollment-token runs
    let output = print_token(&install.config);

    // THEN it succeeds, and standard output is the token and a newline, nothing else
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(stdout(&output), format!("{token}\n"));
}

#[test]
fn given_an_installed_config_whose_database_does_not_exist_when_the_token_is_printed_then_it_fails_and_creates_no_database()
 {
    // GIVEN an installed config whose database was never made
    let install = installed_config();

    // WHEN --print-enrollment-token runs
    let output = print_token(&install.config);

    // THEN it fails, saying so on standard error, with nothing on standard output
    assert!(!output.status.success());
    assert!(stdout(&output).is_empty(), "{}", stdout(&output));
    assert!(
        stderr(&output).starts_with("Cannot read the enrollment token: "),
        "{}",
        stderr(&output)
    );
    // AND there is still no database
    assert!(!install.database.exists());
}

#[test]
fn given_an_empty_database_file_when_the_token_is_printed_then_it_says_to_start_the_server_and_writes_nothing() {
    // GIVEN an installed config whose database file is empty (no server has set it up)
    let install = installed_config();
    std::fs::write(&install.database, b"").expect("create an empty file");

    // WHEN --print-enrollment-token runs
    let output = print_token(&install.config);

    // THEN it fails, saying the server has to set the database up first
    assert!(!output.status.success());
    assert!(stderr(&output).contains(UNSET_DATABASE), "{}", stderr(&output));
    // AND the file is still empty: no schema was made
    assert_eq!(std::fs::metadata(&install.database).expect("stat").len(), 0);
}

#[test]
fn given_no_config_when_the_token_is_printed_then_it_fails_and_creates_neither_the_config_nor_its_directory() {
    // GIVEN a config path in a directory that does not exist
    let dir = PrivateScratch::new();
    let missing_dir = dir.path().join("etc");
    let config = missing_dir.join("TheWatcherServer.conf");

    // WHEN --print-enrollment-token runs
    let output = print_token(&config);

    // THEN it fails naming the missing config, and creates nothing
    assert!(!output.status.success());
    assert!(
        stderr(&output).contains("there is no server config at"),
        "{}",
        stderr(&output)
    );
    assert!(!missing_dir.exists());
    let _ = &dir;
}

#[test]
fn given_a_config_from_an_earlier_release_with_its_own_token_when_the_token_is_printed_then_the_databases_token_is_printed()
 {
    // GIVEN an installed config that still sets ENROLLMENT_TOKEN, and its database set up
    let install = installed_config();
    let mut text = std::fs::read_to_string(&install.config).expect("read the config");
    text.push_str("ENROLLMENT_TOKEN=the-old-configured-token\n");
    std::fs::write(&install.config, text).expect("write the config");
    let store = make_store("sqlite", &install.database.to_string_lossy(), &|| {
        Ok("first".to_string())
    })
    .expect("set up the database");
    let token = store.get_enrollment_token(GLOBAL_TENANT_ID).unwrap().unwrap().token;
    drop(store);

    // WHEN --print-enrollment-token runs
    let output = print_token(&install.config);

    // THEN it prints the database's token, never the configured one
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(stdout(&output), format!("{token}\n"));
    let _ = &install.dir;
}
