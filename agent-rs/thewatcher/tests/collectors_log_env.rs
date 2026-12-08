//! `LOG_ALLOWED_DIRS` read from the process environment. The environment is
//! process-global, so this file holds the only test that touches it.

mod collectors_log_support;

use collectors_log_support::*;
use thewatcher::collectors::log::parse_log_allowed_dirs_from_env;

#[test]
fn given_the_environment_variable_when_the_allowlist_is_read_then_it_follows_the_variable() {
    // GIVEN LOG_ALLOWED_DIRS set to two directories with the platform separator
    let scratch = Scratch::new();
    let separator = if cfg!(windows) { ";" } else { ":" };
    let value = [scratch.dir("logs-a"), scratch.dir("logs-b")]
        .iter()
        .map(|d| d.to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join(separator);
    // SAFETY: this is the only test in this test binary, so no other thread reads or writes the
    // environment while it runs.
    unsafe { std::env::set_var("LOG_ALLOWED_DIRS", &value) };

    // WHEN the allowlist is read
    let set = parse_log_allowed_dirs_from_env();

    // THEN both directories are present
    assert_eq!(set.len(), 2);

    // AND WHEN the variable is removed
    // SAFETY: as above.
    unsafe { std::env::remove_var("LOG_ALLOWED_DIRS") };

    // THEN the allowlist is empty, which disables log monitoring
    assert!(parse_log_allowed_dirs_from_env().is_empty());
}
