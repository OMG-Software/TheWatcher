//! Log monitor security tests (SEC-10; port of `log_collector_security_test.cpp`).
//!
//! Dashboard operators choose which files the agent reads and which lines
//! surface on the dashboard. These tests pin the agent-side defence: an
//! allowlist the server cannot change, symlink resolution, regular-files-only,
//! and hard caps on reads and matches per tick.

mod collectors_log_support;

use collectors_log_support::*;
use thewatcher::collectors::log::{LogCollector, is_path_allowed};

fn red(path: &std::path::Path) -> thewatcher::collector_config::LogMonitorConfig {
    make_config(path, "ERROR", "log:sec", "red")
}

/// Sets up `path` (empty) as watched and polls once, so later writes are new content.
fn watch_and_settle(collector: &mut LogCollector, path: &std::path::Path) {
    write_file(path, "");
    collector.set_configs(vec![red(path)]);
    collector.tick();
    collector.take_matches();
}

// ── The allowlist ────────────────────────────────────────────────────────────

#[test]
fn given_no_allowlist_when_ticked_then_nothing_is_read_because_the_default_is_fail_closed() {
    // GIVEN a collector with no allowlist and a matching log file
    let scratch = Scratch::new();
    let mut collector = LogCollector::new();
    let path = scratch.dir("fail-closed").join("app.log");
    watch_and_settle(&mut collector, &path);
    write_file(&path, "ERROR leaked\n");

    // WHEN it ticks
    // THEN nothing is read
    assert!(tick_and_take(&mut collector).is_empty());
}

#[test]
fn given_an_allowlist_of_only_unresolvable_entries_when_ticked_then_nothing_is_read() {
    // GIVEN allowlist entries that are empty or cannot be resolved (a path under a regular file)
    let scratch = Scratch::new();
    let mut collector = LogCollector::new();
    let dir = scratch.dir("bad-entries");
    let path = dir.join("app.log");
    let blocker = dir.join("blocker");
    write_file(&blocker, "not a directory");
    collector.set_allowed_dirs(vec![std::path::PathBuf::new(), blocker.join("sub")]);
    watch_and_settle(&mut collector, &path);
    write_file(&path, "ERROR leaked\n");

    // WHEN it ticks
    // THEN the dropped entries allow nothing, and an empty entry does not allow everything
    assert!(tick_and_take(&mut collector).is_empty());
}

#[test]
fn given_an_allowlist_for_dir_a_when_both_dirs_have_matches_then_only_dir_a_is_read() {
    // GIVEN a collector allowed to read dir A, with files in A and in dir B
    let scratch = Scratch::new();
    let mut collector = LogCollector::new();
    let path_a = scratch.dir("inside").join("inside.log");
    let path_b = scratch.dir("outside").join("outside.log");
    write_file(&path_a, "");
    write_file(&path_b, "");
    collector.set_allowed_dirs(vec![scratch.dir("inside")]);
    collector.set_configs(vec![red(&path_a), red(&path_b)]);
    collector.tick();
    collector.take_matches();
    write_file(&path_a, "ERROR inside\n");
    write_file(&path_b, "ERROR outside\n");

    // WHEN it ticks
    let matches = tick_and_take(&mut collector);

    // THEN only the allowed file is read
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0].path, path_a.to_string_lossy());
}

#[test]
fn given_a_sibling_directory_sharing_a_name_prefix_when_ticked_then_it_is_not_inside_the_allowlist() {
    // GIVEN an allowed directory "allowed" and a sibling "allowed2"
    let scratch = Scratch::new();
    let mut collector = LogCollector::new();
    let sibling = scratch.dir("allowed2");
    let path = sibling.join("app.log");
    collector.set_allowed_dirs(vec![scratch.dir("allowed")]);
    watch_and_settle(&mut collector, &path);
    write_file(&path, "ERROR sibling\n");

    // WHEN it ticks
    // THEN whole path components are compared, so the sibling is refused
    assert!(tick_and_take(&mut collector).is_empty());
}

#[test]
fn given_a_relative_path_with_dot_dot_when_it_leaves_the_allowlist_then_it_is_refused() {
    // GIVEN a configured path that climbs out of the allowed directory with ".."
    let scratch = Scratch::new();
    let mut collector = LogCollector::new();
    let inside = scratch.dir("climb-in");
    let outside = scratch.dir("climb-out").join("secret.log");
    write_file(&outside, "");
    collector.set_allowed_dirs(vec![inside.clone()]);
    let climbing = inside.join("..").join("climb-out").join("secret.log");
    collector.set_configs(vec![red(&climbing)]);
    collector.tick();
    collector.take_matches();
    write_file(&outside, "ERROR secret\n");

    // WHEN it ticks
    // THEN the path is resolved first and refused
    assert!(tick_and_take(&mut collector).is_empty());
}

#[test]
fn given_dot_dot_after_a_directory_that_does_not_exist_when_it_leaves_the_allowlist_then_it_is_refused() {
    // GIVEN a configured path that climbs out of the allowed directory with
    // ".." placed after a directory that does not exist, so they cannot be
    // resolved on disk and the path still starts with the allowed directory
    let scratch = Scratch::new();
    let mut collector = LogCollector::new();
    let inside = scratch.dir("dangle-in");
    let outside = scratch.dir("dangle-out").join("secret.log");
    write_file(&outside, "");
    collector.set_allowed_dirs(vec![inside.clone()]);
    let climbing = inside
        .join("missing")
        .join("..")
        .join("..")
        .join("dangle-out")
        .join("secret.log");
    collector.set_configs(vec![red(&climbing)]);
    collector.tick();
    collector.take_matches();
    write_file(&outside, "ERROR secret\n");

    // WHEN it ticks
    // THEN the path is refused: Windows resolves the ".." by name, which
    // lands outside, and on Linux the unresolvable ".." is an error
    assert!(tick_and_take(&mut collector).is_empty());
}

#[test]
fn given_an_allowlist_entry_spelled_with_dot_dot_when_ticked_then_it_is_canonicalized_and_the_file_is_read() {
    // GIVEN an allowlist entry "dir/child/.."
    let scratch = Scratch::new();
    let mut collector = LogCollector::new();
    let dir = scratch.dir("canon-dotdot");
    let path = dir.join("app.log");
    collector.set_allowed_dirs(vec![scratch.dir("canon-dotdot/child").join("..")]);
    watch_and_settle(&mut collector, &path);
    write_file(&path, "ERROR reachable\n");

    // WHEN it ticks
    // THEN the file is still read
    assert_eq!(tick_and_take(&mut collector).len(), 1);
}

#[test]
fn given_an_allowlist_entry_that_does_not_exist_yet_when_the_file_appears_then_it_is_read() {
    // GIVEN an allowed directory that has not been created yet (weakly canonical, like C++)
    let scratch = Scratch::new();
    let mut collector = LogCollector::new();
    let dir = scratch.dir("later-parent").join("later-child");
    let path = dir.join("app.log");
    collector.set_allowed_dirs(vec![dir.clone()]);
    collector.set_configs(vec![red(&path)]);
    collector.tick();

    // WHEN the directory and file appear and are polled
    std::fs::create_dir_all(&dir).expect("create the allowed directory");
    write_file(&path, "ERROR hello\n");
    let matches = tick_and_take(&mut collector);

    // THEN the file is read from its first byte
    assert_eq!(matches.len(), 1);
}

// ── Symlinks ─────────────────────────────────────────────────────────────────

#[test]
fn given_a_symlink_in_the_allowlist_pointing_outside_when_ticked_then_it_is_not_followed() {
    // GIVEN dir A allowed and a symlink in A pointing at a file in dir B
    let scratch = Scratch::new();
    let mut collector = LogCollector::new();
    let dir_a = scratch.dir("link-src");
    let real_file = scratch.dir("link-dst").join("secret.log");
    write_file(&real_file, "ERROR secret\n");
    let link = dir_a.join("link.log");
    if !try_symlink_file(&real_file, &link) {
        return;
    }
    collector.set_allowed_dirs(vec![dir_a]);
    collector.set_configs(vec![red(&link)]);

    // WHEN it ticks
    // THEN the symlink is not followed
    assert!(tick_and_take(&mut collector).is_empty());
}

#[test]
fn given_a_symlink_in_the_allowlist_pointing_inside_when_ticked_then_the_real_file_is_read() {
    // GIVEN a symlink in the allowed dir pointing at another file in the allowed dir
    let scratch = Scratch::new();
    let mut collector = LogCollector::new();
    let dir = scratch.dir("link-inside");
    let real_file = dir.join("real.log");
    let link = dir.join("link.log");
    write_file(&real_file, "");
    if !try_symlink_file(&real_file, &link) {
        return;
    }
    collector.set_allowed_dirs(vec![dir]);
    collector.set_configs(vec![red(&link)]);
    collector.tick();
    collector.take_matches();
    write_file(&real_file, "ERROR via link\n");

    // WHEN it ticks
    let matches = tick_and_take(&mut collector);

    // THEN its real location is allowed, so it is read, reported under the configured path
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0].path, link.to_string_lossy());
}

#[test]
fn given_an_allowlist_entry_that_is_a_symlink_when_the_real_directory_is_used_then_the_file_is_read() {
    // GIVEN an allowlist entry that is a symlink to the real log directory
    let scratch = Scratch::new();
    let mut collector = LogCollector::new();
    let real_dir = scratch.dir("canon-real");
    let alias = real_dir.parent().expect("a parent").join("canon-alias");
    if !try_symlink_dir(&real_dir, &alias) {
        return;
    }
    let path = real_dir.join("app.log");
    collector.set_allowed_dirs(vec![alias]);
    watch_and_settle(&mut collector, &path);
    write_file(&path, "ERROR via alias\n");

    // WHEN it ticks
    // THEN the file under the resolved directory is read
    assert_eq!(tick_and_take(&mut collector).len(), 1);
}

#[test]
fn given_a_tailed_file_when_it_is_replaced_by_a_symlink_to_an_outside_file_then_the_outside_file_is_not_read() {
    // GIVEN a log file in the allowlist that has already been tailed once
    let scratch = Scratch::new();
    let mut collector = LogCollector::new();
    let dir_a = scratch.dir("swap-inside");
    let secret = scratch.dir("swap-outside").join("secret.log");
    let path = dir_a.join("app.log");
    write_file(&secret, "ERROR secret\n");
    collector.set_allowed_dirs(vec![dir_a]);
    watch_and_settle(&mut collector, &path);
    write_file(&path, "ERROR before swap\n");
    assert_eq!(tick_and_take(&mut collector).len(), 1);

    // WHEN the file is replaced by a symlink to the outside file
    std::fs::remove_file(&path).expect("remove the log");
    if !try_symlink_file(&secret, &path) {
        return;
    }

    // THEN the outside file is not read
    assert!(tick_and_take(&mut collector).is_empty());
}

// ── Non-regular files ────────────────────────────────────────────────────────

#[cfg(unix)]
#[test]
fn given_a_fifo_in_the_allowlist_when_ticked_then_it_is_rejected_without_blocking() {
    // GIVEN a FIFO named like a log file inside the allowed directory
    use std::os::unix::ffi::OsStrExt;
    let scratch = Scratch::new();
    let mut collector = LogCollector::new();
    let dir = scratch.dir("fifo");
    let fifo = dir.join("pipe.log");
    let c_path = std::ffi::CString::new(fifo.as_os_str().as_bytes()).expect("no NUL in the path");
    // SAFETY: c_path is a valid NUL-terminated path and mkfifo keeps no pointer to it.
    assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
    collector.set_allowed_dirs(vec![dir]);
    collector.set_configs(vec![red(&fifo)]);

    // WHEN it ticks with no writer on the FIFO (a blocking open would hang here forever)
    // THEN the FIFO is rejected and nothing is produced
    assert!(tick_and_take(&mut collector).is_empty());
}

#[test]
fn given_a_directory_path_when_ticked_then_nothing_is_read() {
    // GIVEN a config naming a directory
    let scratch = Scratch::new();
    let mut collector = LogCollector::new();
    let dir = scratch.dir("not-a-file");
    collector.set_allowed_dirs(vec![dir.clone()]);
    collector.set_configs(vec![red(&dir)]);

    // WHEN it ticks
    // THEN the directory is not read and nothing is produced
    assert!(tick_and_take(&mut collector).is_empty());
}

// ── Caps ─────────────────────────────────────────────────────────────────────

#[test]
fn given_a_line_far_beyond_the_line_cap_when_ticked_then_the_reported_line_is_truncated() {
    // GIVEN one 300 KiB matching line
    let scratch = Scratch::new();
    let mut collector = LogCollector::new();
    let dir = scratch.dir("long-line");
    let path = dir.join("huge.log");
    collector.set_allowed_dirs(vec![dir]);
    watch_and_settle(&mut collector, &path);
    write_file(&path, format!("ERROR {}\n", "x".repeat(300 * 1024)));

    // WHEN it ticks
    let matches = tick_and_take(&mut collector);

    // THEN the matched line is capped at 64 KiB, not the whole monster
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0].matched_line.len(), 64 * 1024);
}

#[test]
fn given_more_matching_lines_than_one_tick_allows_when_ticked_twice_then_100_then_the_rest_are_reported() {
    // GIVEN 150 matching lines
    let scratch = Scratch::new();
    let mut collector = LogCollector::new();
    let dir = scratch.dir("match-cap");
    let path = dir.join("many.log");
    collector.set_allowed_dirs(vec![dir]);
    watch_and_settle(&mut collector, &path);
    write_file(&path, (0..150).map(|i| format!("ERROR line {i}\n")).collect::<String>());

    // WHEN it ticks twice
    let first = tick_and_take(&mut collector);
    let second = tick_and_take(&mut collector);

    // THEN the first tick caps at 100 matches and the rest follow in order
    assert_eq!(first.len(), 100);
    assert_eq!(second.len(), 50);
    assert_eq!(first[0].matched_line, "ERROR line 0");
    assert_eq!(second[0].matched_line, "ERROR line 100");
}

#[test]
fn given_a_2_mib_line_when_ticked_until_consumed_then_it_matches_once_and_the_next_line_once() {
    // GIVEN a 2 MiB line (beyond the per-tick byte cap) followed by a short matching line
    let scratch = Scratch::new();
    let mut collector = LogCollector::new();
    let dir = scratch.dir("monster-line");
    let path = dir.join("monster.log");
    collector.set_allowed_dirs(vec![dir]);
    watch_and_settle(&mut collector, &path);
    write_file(&path, format!("ERROR {}\nERROR next\n", "x".repeat(2 * 1024 * 1024)));

    // WHEN it ticks until the file is consumed
    let mut all = Vec::new();
    for _ in 0..4 {
        all.extend(tick_and_take(&mut collector));
    }

    // THEN the truncated line matches once and the following line matches once
    assert_eq!(all.len(), 2);
    assert!(all[0].matched_line.len() <= 64 * 1024);
    assert_eq!(all[1].matched_line, "ERROR next");
}

#[test]
fn given_a_line_of_exactly_the_line_cap_when_it_ends_normally_then_it_is_matched_whole_once() {
    // GIVEN a matching line of exactly 64 KiB followed by a short one
    let scratch = Scratch::new();
    let mut collector = LogCollector::new();
    let dir = scratch.dir("exact-cap");
    let path = dir.join("exact.log");
    collector.set_allowed_dirs(vec![dir]);
    watch_and_settle(&mut collector, &path);
    let exact = format!("ERROR {}", "x".repeat(64 * 1024 - 6));
    write_file(&path, format!("{exact}\nERROR next\n"));

    // WHEN it ticks
    let matches = tick_and_take(&mut collector);

    // THEN both lines match once and the first is not truncated
    assert_eq!(lines(&matches), [exact.as_str(), "ERROR next"]);
}

#[test]
fn given_a_watch_that_starts_inside_an_over_long_line_when_the_line_ends_then_its_tail_is_not_matched() {
    // GIVEN a file whose last 64 KiB hold no newline (the middle of an over-long line) when monitoring starts
    let scratch = Scratch::new();
    let mut collector = LogCollector::new();
    let dir = scratch.dir("start-in-monster");
    let path = dir.join("startmonster.log");
    collector.set_allowed_dirs(vec![dir]);
    write_file(&path, format!("old\n{}", "x".repeat(100 * 1024)));
    collector.set_configs(vec![red(&path)]);
    collector.tick();
    collector.take_matches();

    // WHEN the line ends with a would-be match in its tail, and a short matching line follows
    append_raw(&path, "ERROR tail of the monster\nERROR next\n");
    let matches = tick_and_take(&mut collector);

    // THEN the rest of the over-long line is dropped and only the next line matches
    assert_eq!(lines(&matches), ["ERROR next"]);
}

// ── Environment and ReDoS ────────────────────────────────────────────────────

#[test]
fn given_long_lines_and_recursion_heavy_patterns_when_ticked_then_only_the_short_matching_line_reports() {
    // GIVEN a 64 KiB line that does not match and a short line that does, for two patterns
    for pattern in ["ERROR.*timeout", "(ab)*c"] {
        let scratch = Scratch::new();
        let mut collector = LogCollector::new();
        let dir = scratch.dir("regex-depth");
        let path = dir.join("deep.log");
        collector.set_allowed_dirs(vec![dir]);
        write_file(&path, "");
        collector.set_configs(vec![make_config(&path, pattern, "log:sec", "red")]);
        collector.tick();
        collector.take_matches();
        write_file(&path, format!("ERROR {}\nERROR timeout c\n", "a".repeat(64 * 1024 - 7)));

        // WHEN it ticks twice
        let mut matches = tick_and_take(&mut collector);
        matches.extend(tick_and_take(&mut collector));

        // THEN the agent does not crash and only the short line matches
        assert_eq!(lines(&matches), ["ERROR timeout c"], "{pattern}");
    }
}

#[test]
fn given_a_line_whose_match_lies_beyond_4_kib_when_ticked_then_the_whole_line_is_searched() {
    // GIVEN a 60 KiB line whose only match lies after its first 4 KiB
    // (the C++ agent stops matching at 4 KiB to bound std::regex recursion; the linear-time
    // engine has no such limit, so this is a documented difference)
    let scratch = Scratch::new();
    let mut collector = LogCollector::new();
    let dir = scratch.dir("regex-beyond-limit");
    let path = dir.join("beyond.log");
    collector.set_allowed_dirs(vec![dir]);
    watch_and_settle(&mut collector, &path);
    write_file(
        &path,
        format!("{} ERROR db timeout {}\n", "x".repeat(8 * 1024), "x".repeat(50 * 1024)),
    );

    // WHEN it ticks
    // THEN the match is found
    assert_eq!(tick_and_take(&mut collector).len(), 1);
}

#[test]
fn given_an_end_anchored_pattern_and_a_long_line_when_the_pattern_is_mid_line_then_it_does_not_match() {
    // GIVEN a 60 KiB line with ERROR at 4 KiB, not at its end
    let scratch = Scratch::new();
    let mut collector = LogCollector::new();
    let dir = scratch.dir("regex-anchor-cut");
    let path = dir.join("anchor.log");
    collector.set_allowed_dirs(vec![dir]);
    write_file(&path, "");
    collector.set_configs(vec![make_config(&path, "ERROR$", "log:sec", "red")]);
    collector.tick();
    collector.take_matches();
    write_file(
        &path,
        format!("{}ERROR{}\n", "x".repeat(4 * 1024 - 5), "y".repeat(56 * 1024)),
    );

    // WHEN it ticks
    // THEN "$" does not match in the middle of the line
    assert!(tick_and_take(&mut collector).is_empty());
}

#[test]
fn given_nested_groups_beyond_the_limit_when_ticked_then_the_pattern_is_skipped_and_16_levels_work() {
    // GIVEN patterns with 16 and 17 nested groups that both match the line "ab"
    let scratch = Scratch::new();
    let mut collector = LogCollector::new();
    let dir = scratch.dir("regex-depth-boundary");
    let path16 = dir.join("depth16.log");
    let path17 = dir.join("depth17.log");
    let nested = |depth: usize| format!("{}a{}b", "(".repeat(depth), ")".repeat(depth));
    collector.set_allowed_dirs(vec![dir]);
    write_file(&path16, "");
    write_file(&path17, "");
    collector.set_configs(vec![
        make_config(&path16, &nested(16), "log:16", "red"),
        make_config(&path17, &nested(17), "log:17", "red"),
    ]);
    collector.tick();
    collector.take_matches();
    write_file(&path16, "ab\n");
    write_file(&path17, "ab\n");

    // WHEN it ticks
    let matches = tick_and_take(&mut collector);

    // THEN 16 levels match and 17 levels are skipped
    assert_eq!(count_for(&matches, "log:16"), 1);
    assert_eq!(count_for(&matches, "log:17"), 0);
}

#[test]
fn given_shallow_groups_a_bracket_class_and_escaped_parens_when_ticked_then_the_pattern_is_used() {
    // GIVEN a pattern with groups, escaped parentheses and a class holding "(" and an escaped "]"
    // (ECMAScript allows a bare "[" inside a class; the regex crate needs it escaped)
    let scratch = Scratch::new();
    let mut collector = LogCollector::new();
    let dir = scratch.dir("regex-shallow");
    let path = dir.join("shallow.log");
    collector.set_allowed_dirs(vec![dir]);
    write_file(&path, "");
    collector.set_configs(vec![make_config(
        &path,
        r"(ERROR|WARN) \((disk|net)\) [\[(]sda[)\]] (time(out))",
        "log:sec",
        "red",
    )]);
    collector.tick();
    collector.take_matches();
    write_file(&path, "ERROR (disk) [sda] timeout\n");

    // WHEN it ticks
    // THEN the pattern is used normally
    assert_eq!(tick_and_take(&mut collector).len(), 1);
}

#[test]
fn given_a_catastrophic_pattern_when_ticked_then_it_neither_hangs_nor_blocks_other_watches() {
    // GIVEN (a+)+$ and a healthy watch on a file holding a line that almost matches
    let scratch = Scratch::new();
    let mut collector = LogCollector::new();
    let dir = scratch.dir("redos");
    let path = dir.join("redos.log");
    write_file(&path, "");
    collector.set_allowed_dirs(vec![dir]);
    collector.set_configs(vec![
        make_config(&path, "(a+)+$", "log:bad", "red"),
        make_config(&path, "almost", "log:good", "red"),
    ]);
    collector.tick();
    collector.take_matches();
    // 40 a's then a character that defeats "(a+)+$": exponential on a backtracking engine.
    write_file(&path, format!("{}! almost\n", "a".repeat(40)));

    // WHEN it ticks
    let matches = tick_and_take(&mut collector);

    // THEN it returns promptly with only the healthy watch's match
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0].indicator_name, "log:good");
}

// ── Path comparison (the re-check of the opened file uses the same rule) ─────

#[test]
fn given_a_path_and_directories_when_checked_then_whole_components_decide_containment() {
    // GIVEN allowed directories as resolved paths
    let scratch = Scratch::new();
    let allowed = scratch.dir("contain");
    let dirs = [allowed.clone()];

    // WHEN paths are checked
    // THEN files below the directory pass, the directory itself passes (it is under itself),
    // and a longer sibling name, a parent and an empty allowlist entry do not
    assert!(is_path_allowed(&allowed.join("app.log"), &dirs));
    assert!(is_path_allowed(&allowed.join("sub").join("app.log"), &dirs));
    assert!(is_path_allowed(&allowed, &dirs));
    assert!(!is_path_allowed(&scratch.dir("contain2").join("app.log"), &dirs));
    assert!(!is_path_allowed(allowed.parent().expect("a parent"), &dirs));
    assert!(!is_path_allowed(&allowed.join("app.log"), &[std::path::PathBuf::new()]));
    assert!(!is_path_allowed(&allowed.join("app.log"), &[]));
}

#[cfg(windows)]
mod windows_paths {
    use super::*;

    /// The `\\?\` form that `std::fs::canonicalize` returns on Windows.
    fn verbatim(path: &std::path::Path) -> std::path::PathBuf {
        std::path::PathBuf::from(format!(r"\\?\{}", path.display()))
    }

    #[test]
    fn given_an_allowlist_entry_in_verbatim_form_when_a_plain_path_is_watched_then_the_file_is_read() {
        // GIVEN an allowlist entry spelled `\\?\C:\...` and a watch with an ordinary path
        let scratch = Scratch::new();
        let mut collector = LogCollector::new();
        let dir = scratch.dir("verbatim");
        let path = dir.join("app.log");
        collector.set_allowed_dirs(vec![verbatim(&dir)]);
        write_file(&path, "");
        collector.set_configs(vec![red(&path)]);
        collector.tick();
        collector.take_matches();
        write_file(&path, "ERROR verbatim\n");

        // WHEN it ticks
        // THEN both sides compare in one form and the file is read
        assert_eq!(tick_and_take(&mut collector).len(), 1);
    }

    #[test]
    fn given_a_verbatim_watch_path_when_the_allowlist_is_plain_then_the_file_is_read() {
        // GIVEN a watch path in `\\?\` form and an ordinary allowlist entry
        let scratch = Scratch::new();
        let mut collector = LogCollector::new();
        let dir = scratch.dir("verbatim-watch");
        let path = dir.join("app.log");
        collector.set_allowed_dirs(vec![dir]);
        write_file(&path, "");
        // std::fs::canonicalize already returns the `\\?\` form.
        let verbatim_path = path.canonicalize().expect("canonicalize");
        assert!(verbatim_path.to_string_lossy().starts_with(r"\\?\"));
        collector.set_configs(vec![red(&verbatim_path)]);
        collector.tick();
        collector.take_matches();
        write_file(&path, "ERROR verbatim\n");

        // WHEN it ticks
        // THEN the file is read
        assert_eq!(tick_and_take(&mut collector).len(), 1);
    }

    #[test]
    fn given_a_path_in_another_case_when_the_allowlist_differs_in_case_then_the_file_is_read() {
        // GIVEN NTFS (case-insensitive): an upper-case allowlist entry and a lower-case watch path
        let scratch = Scratch::new();
        let mut collector = LogCollector::new();
        let dir = scratch.dir("CaseDir");
        let path = dir.join("app.log");
        let upper = std::path::PathBuf::from(dir.to_string_lossy().to_uppercase());
        let lower = std::path::PathBuf::from(path.to_string_lossy().to_lowercase());
        collector.set_allowed_dirs(vec![upper]);
        write_file(&path, "");
        collector.set_configs(vec![red(&lower)]);
        collector.tick();
        collector.take_matches();
        write_file(&path, "ERROR cased\n");

        // WHEN it ticks
        // THEN components compare case-insensitively and the file is read
        assert_eq!(tick_and_take(&mut collector).len(), 1);
    }

    #[test]
    fn given_the_drive_letter_in_another_case_when_checked_then_the_path_is_allowed() {
        // GIVEN `c:\logs` and `C:\LOGS\app.log`
        // WHEN checked
        // THEN the prefix and the names compare case-insensitively
        let dirs = [std::path::PathBuf::from(r"c:\logs")];
        assert!(is_path_allowed(std::path::Path::new(r"C:\LOGS\app.log"), &dirs));
        assert!(!is_path_allowed(std::path::Path::new(r"D:\logs\app.log"), &dirs));
    }

    #[test]
    fn given_a_reparse_point_in_the_final_component_when_ticked_then_it_is_refused() {
        // GIVEN a directory junction/symlink named like a log file, pointing at a directory
        let scratch = Scratch::new();
        let mut collector = LogCollector::new();
        let dir = scratch.dir("reparse");
        let target = scratch.dir("reparse-target");
        let link = dir.join("link.log");
        if !try_symlink_dir(&target, &link) {
            return;
        }
        collector.set_allowed_dirs(vec![dir, target]);
        collector.set_configs(vec![red(&link)]);

        // WHEN it ticks
        // THEN nothing is read
        assert!(tick_and_take(&mut collector).is_empty());
    }
}
