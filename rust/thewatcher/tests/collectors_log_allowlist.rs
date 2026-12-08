//! Parsing of the `LOG_ALLOWED_DIRS` list (SEC-10). The list is agent-local:
//! the server cannot change it, and an empty list disables log monitoring.

mod collectors_log_support;

use std::path::Path;

use collectors_log_support::*;
use thewatcher::collectors::log::{LogCollector, parse_log_allowed_dirs};

/// The platform's path-list separator for `LOG_ALLOWED_DIRS`.
const SEPARATOR: char = if cfg!(windows) { ';' } else { ':' };

fn join(entries: &[&Path]) -> String {
    entries
        .iter()
        .map(|e| e.to_string_lossy())
        .collect::<Vec<_>>()
        .join(&SEPARATOR.to_string())
}

/// Hands the parsed list to a collector, watches `path` and reports whether a new line in it is read.
fn is_read_with(dirs: Vec<std::path::PathBuf>, path: &Path) -> bool {
    let mut collector = LogCollector::new();
    collector.set_allowed_dirs(dirs);
    write_file(path, "");
    collector.set_configs(vec![watch(path, "ERROR")]);
    collector.tick();
    collector.take_matches();
    write_lines(path, &["ERROR line"]);
    !tick_and_take(&mut collector).is_empty()
}

#[test]
fn given_two_directories_in_the_list_when_parsed_then_files_in_both_are_read() {
    // GIVEN a list of two directories joined with the platform separator
    let scratch = Scratch::new();
    let (dir_a, dir_b) = (scratch.dir("logs-a"), scratch.dir("logs-b"));
    let dirs = parse_log_allowed_dirs(join(&[&dir_a, &dir_b]));

    // WHEN it is parsed
    // THEN both directories are present
    assert_eq!(dirs.len(), 2);

    // AND files in each are read by a collector given the list
    assert!(is_read_with(dirs.clone(), &dir_a.join("a.log")));
    assert!(is_read_with(dirs, &dir_b.join("b.log")));
}

#[test]
fn given_an_unset_or_empty_list_when_parsed_then_there_are_no_directories() {
    // GIVEN an empty list and one made only of separators
    // WHEN parsed
    // THEN there is no allowlist, which disables log monitoring (fail closed)
    assert!(parse_log_allowed_dirs("").is_empty());
    assert!(parse_log_allowed_dirs(SEPARATOR.to_string().repeat(3)).is_empty());
}

#[test]
fn given_empty_entries_between_separators_when_parsed_then_they_are_skipped() {
    // GIVEN a list with empty entries around one directory
    let scratch = Scratch::new();
    let dir = scratch.dir("only");
    let value = format!("{SEPARATOR}{}{SEPARATOR}{SEPARATOR}", dir.display());

    // WHEN parsed
    // THEN only the real entry remains (an empty entry would otherwise allow everything)
    assert_eq!(parse_log_allowed_dirs(&value).len(), 1);
}

#[test]
fn given_an_entry_with_dot_dot_when_parsed_then_the_returned_path_is_resolved() {
    // GIVEN an entry spelled "dir/child/.."
    let scratch = Scratch::new();
    let child = scratch.dir("resolve/child");
    let value = child.join("..").to_string_lossy().into_owned();

    // WHEN parsed
    let dirs = parse_log_allowed_dirs(&value);

    // THEN no ".." remains and a file in the parent directory is read
    assert_eq!(dirs.len(), 1);
    assert!(
        !dirs[0].components().any(|c| c == std::path::Component::ParentDir),
        "{:?}",
        dirs[0]
    );
    assert!(is_read_with(dirs, &scratch.dir("resolve").join("app.log")));
}
