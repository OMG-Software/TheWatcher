//! `LOG_ALLOWED_DIRS`, `LOG_ALLOWED_JOURNAL_UNITS` and
//! `LOG_ALLOWED_EVENT_CHANNELS` read from the process environment. The
//! environment is process-global, so this file holds the only test that
//! touches it.

mod collectors_log_support;

use collectors_log_support::*;
use thewatcher::collectors::log::{LogAllowlist, parse_log_allowed_dirs_from_env};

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

    // AND GIVEN all three allowlists set, the name lists comma separated with spaces
    // SAFETY: as above.
    unsafe {
        std::env::set_var("LOG_ALLOWED_DIRS", &value);
        std::env::set_var("LOG_ALLOWED_JOURNAL_UNITS", "nginx, sshd.service,");
        std::env::set_var(
            "LOG_ALLOWED_EVENT_CHANNELS",
            "System,Microsoft-Windows-Sysmon/Operational",
        );
    }

    // WHEN the allowlists are read together
    let allowlist = LogAllowlist::from_env();

    // THEN each holds its own entries
    assert_eq!(allowlist.dirs.len(), 2);
    assert_eq!(allowlist.journal_units, ["nginx", "sshd.service"]);
    assert_eq!(
        allowlist.event_channels,
        ["System", "Microsoft-Windows-Sysmon/Operational"]
    );

    // AND WHEN the variables are removed
    // SAFETY: as above.
    unsafe {
        std::env::remove_var("LOG_ALLOWED_DIRS");
        std::env::remove_var("LOG_ALLOWED_JOURNAL_UNITS");
        std::env::remove_var("LOG_ALLOWED_EVENT_CHANNELS");
    }

    // THEN every allowlist is empty, which disables every log source
    assert_eq!(LogAllowlist::from_env(), LogAllowlist::default());
}
