//! Behaviour of the log collector on real files: matching, tailing, partial
//! lines, rotation and per-watch state (port of `log_collector_test.cpp`).

mod collectors_log_support;

use std::fs;

use collectors_log_support::*;
use thewatcher::collectors::log::LogCollector;

// ── Empty and missing input ──────────────────────────────────────────────────

#[test]
fn given_no_configs_when_ticked_then_there_are_no_matches() {
    // GIVEN a new collector with an allowlist and no configs
    let scratch = Scratch::new();
    let mut collector = scratch.collector();

    // WHEN it ticks, and again after an empty config list is set
    let first = tick_and_take(&mut collector);
    collector.set_configs(Vec::new());
    let second = tick_and_take(&mut collector);

    // THEN nothing is matched
    assert!(first.is_empty());
    assert!(second.is_empty());
}

#[test]
fn given_a_file_that_does_not_exist_when_ticked_then_nothing_is_matched() {
    // GIVEN a config pointing at a path that was never created
    let scratch = Scratch::new();
    let mut collector = scratch.collector();
    collector.set_configs(vec![watch(&scratch.logs().join("never_created.log"), "ERROR")]);

    // WHEN it ticks
    let matches = tick_and_take(&mut collector);

    // THEN no matches are produced and nothing panics
    assert!(matches.is_empty());
}

#[test]
fn given_an_empty_file_when_ticked_then_nothing_is_matched() {
    // GIVEN an existing empty file
    let scratch = Scratch::new();
    let mut collector = scratch.collector();
    let path = scratch.logs().join("empty.log");
    write_file(&path, "");
    collector.set_configs(vec![watch(&path, "ERROR")]);

    // WHEN it ticks
    // THEN nothing is matched
    assert!(tick_and_take(&mut collector).is_empty());
}

// ── Matching ─────────────────────────────────────────────────────────────────

#[test]
fn given_three_lines_with_two_errors_when_ticked_then_two_matches_carry_the_watch_details() {
    // GIVEN a tailed file and lines of which two contain ERROR
    let scratch = Scratch::new();
    let mut collector = scratch.collector();
    let path = scratch.logs().join("matching.log");
    start_tailing(
        &mut collector,
        &path,
        vec![make_config(&path, "ERROR", "log:disk", "amber")],
    );
    write_lines(
        &path,
        &["INFO  application started", "ERROR disk full", "ERROR network timeout"],
    );

    // WHEN it ticks
    let matches = tick_and_take(&mut collector);

    // THEN exactly the two ERROR lines match, with indicator, path and severity passed through
    assert_eq!(lines(&matches), ["ERROR disk full", "ERROR network timeout"]);
    for m in &matches {
        assert_eq!(m.indicator_name, "log:disk");
        assert_eq!(m.path, path.to_string_lossy());
        assert_eq!(m.severity, "amber");
    }
}

#[test]
fn given_lines_without_the_pattern_when_ticked_then_nothing_is_matched() {
    // GIVEN a file whose new lines do not contain the pattern
    let scratch = Scratch::new();
    let mut collector = scratch.collector();
    let path = scratch.logs().join("no_match.log");
    start_tailing(&mut collector, &path, vec![watch(&path, "CRITICAL")]);
    write_lines(&path, &["INFO  all good", "DEBUG verbose line", "TRACE startup"]);

    // WHEN it ticks
    // THEN nothing is matched
    assert!(tick_and_take(&mut collector).is_empty());
}

#[test]
fn given_a_pattern_in_the_middle_of_a_line_when_ticked_then_the_line_matches_unanchored() {
    // GIVEN a pattern without anchors and a line containing it in the middle
    let scratch = Scratch::new();
    let mut collector = scratch.collector();
    let path = scratch.logs().join("search.log");
    start_tailing(&mut collector, &path, vec![watch(&path, "disk [a-z]+ full")]);
    write_lines(&path, &["2026-01-01 warn: disk sda full again"]);

    // WHEN it ticks
    // THEN the search finds it anywhere in the line
    assert_eq!(tick_and_take(&mut collector).len(), 1);
}

#[test]
fn given_a_pattern_in_another_case_when_ticked_then_matching_is_case_sensitive() {
    // GIVEN a pattern ERROR and a lower-case line
    let scratch = Scratch::new();
    let mut collector = scratch.collector();
    let path = scratch.logs().join("case.log");
    start_tailing(&mut collector, &path, vec![watch(&path, "ERROR")]);
    write_lines(&path, &["error: lower case"]);

    // WHEN it ticks
    // THEN it does not match
    assert!(tick_and_take(&mut collector).is_empty());
}

#[test]
fn given_a_line_with_bytes_that_are_not_utf8_when_ticked_then_it_still_matches() {
    // GIVEN a Latin-1 byte in the middle of a line between the two halves of the pattern
    let scratch = Scratch::new();
    let mut collector = scratch.collector();
    let path = scratch.logs().join("latin1.log");
    start_tailing(&mut collector, &path, vec![watch(&path, "ERROR.*timeout")]);
    append_raw(&path, b"ERROR caf\xe9 timeout\n");

    // WHEN it ticks
    let matches = tick_and_take(&mut collector);

    // THEN it matches (the C++ engine matches bytes) and the reported text is valid UTF-8
    assert_eq!(lines(&matches), ["ERROR caf\u{fffd} timeout"]);
}

#[test]
fn given_a_digit_class_when_a_line_holds_non_ascii_digits_then_only_ascii_digits_match() {
    // GIVEN \d and a line with Arabic-Indic digits only
    let scratch = Scratch::new();
    let mut collector = scratch.collector();
    let path = scratch.logs().join("digits.log");
    start_tailing(&mut collector, &path, vec![watch(&path, r"code \d+")]);
    write_lines(&path, &["code \u{663}\u{664}", "code 42"]);

    // WHEN it ticks
    // THEN, as in the C++ byte engine, only the ASCII digits match
    assert_eq!(lines(&tick_and_take(&mut collector)), ["code 42"]);
}

// ── The queue ────────────────────────────────────────────────────────────────

#[test]
fn given_pending_matches_when_taken_twice_then_the_second_take_is_empty() {
    // GIVEN a file that produced two matches
    let scratch = Scratch::new();
    let mut collector = scratch.collector();
    let path = scratch.logs().join("drain.log");
    start_tailing(&mut collector, &path, vec![watch(&path, "ERROR")]);
    write_lines(&path, &["ERROR first", "ERROR second"]);
    collector.tick();

    // WHEN the matches are taken, then taken again without a tick
    let first = collector.take_matches();
    let second = collector.take_matches();

    // THEN the first take returns both and the queue is then empty
    assert_eq!(first.len(), 2);
    assert!(second.is_empty());
}

#[test]
fn given_matches_from_two_ticks_when_taken_once_then_both_ticks_are_returned() {
    // GIVEN two ticks with no take between them
    let scratch = Scratch::new();
    let mut collector = scratch.collector();
    let path = scratch.logs().join("accumulate.log");
    start_tailing(&mut collector, &path, vec![watch(&path, "ERROR")]);
    write_lines(&path, &["ERROR one"]);
    collector.tick();
    write_lines(&path, &["ERROR two"]);
    collector.tick();

    // WHEN the matches are taken
    // THEN they come back in order
    assert_eq!(lines(&collector.take_matches()), ["ERROR one", "ERROR two"]);
}

// ── Incremental tailing ──────────────────────────────────────────────────────

#[test]
fn given_a_processed_line_when_another_is_appended_then_only_the_new_line_matches() {
    // GIVEN a file whose first line was processed
    let scratch = Scratch::new();
    let mut collector = scratch.collector();
    let path = scratch.logs().join("incremental.log");
    start_tailing(&mut collector, &path, vec![watch(&path, "ERROR")]);
    write_lines(&path, &["ERROR first line"]);
    assert_eq!(tick_and_take(&mut collector).len(), 1);

    // WHEN a second line is appended
    write_lines(&path, &["ERROR second line"]);
    let matches = tick_and_take(&mut collector);

    // THEN only the new line matches
    assert_eq!(lines(&matches), ["ERROR second line"]);
}

#[test]
fn given_a_processed_file_when_nothing_is_appended_then_the_next_tick_is_empty() {
    // GIVEN a processed line
    let scratch = Scratch::new();
    let mut collector = scratch.collector();
    let path = scratch.logs().join("idle.log");
    start_tailing(&mut collector, &path, vec![watch(&path, "ERROR")]);
    write_lines(&path, &["ERROR first line"]);
    assert_eq!(tick_and_take(&mut collector).len(), 1);

    // WHEN nothing is appended
    // THEN the next tick matches nothing
    assert!(tick_and_take(&mut collector).is_empty());
}

// ── Rotation ─────────────────────────────────────────────────────────────────

#[test]
fn given_a_truncated_file_when_new_content_is_written_then_it_is_read_from_the_start() {
    // GIVEN a file with two processed lines
    let scratch = Scratch::new();
    let mut collector = scratch.collector();
    let path = scratch.logs().join("rotation.log");
    start_tailing(&mut collector, &path, vec![watch(&path, "ERROR")]);
    write_lines(&path, &["ERROR stale line 1", "ERROR stale line 2"]);
    assert_eq!(tick_and_take(&mut collector).len(), 2);

    // WHEN the file is truncated and shorter new content is written
    write_file(&path, "ERROR new line after rotation\n");
    let matches = tick_and_take(&mut collector);

    // THEN the new line is returned, so the file was re-read from offset 0
    assert_eq!(lines(&matches), ["ERROR new line after rotation"]);
}

#[test]
fn given_a_renamed_file_when_a_longer_new_file_appears_then_it_is_read_from_its_start() {
    // GIVEN a tailed file that is rotated by renaming it and creating a new file
    let scratch = Scratch::new();
    let mut collector = scratch.collector();
    let path = scratch.logs().join("replaced.log");
    start_tailing(&mut collector, &path, vec![watch(&path, "ERROR")]);
    write_lines(&path, &["ERROR a"]);
    assert_eq!(tick_and_take(&mut collector).len(), 1);

    // WHEN the new file is already longer than the old read offset when polled
    fs::rename(&path, scratch.logs().join("replaced.log.1")).expect("rename");
    write_lines(&path, &["ERROR new 1", "ERROR new 2", "ERROR new 3"]);
    let matches = tick_and_take(&mut collector);

    // THEN all its lines are reported, from byte 0
    assert_eq!(matches.len(), 3);
}

#[test]
fn given_a_deleted_file_when_it_is_recreated_then_its_content_is_read_from_the_start() {
    // GIVEN a tailed file that disappears between polls
    let scratch = Scratch::new();
    let mut collector = scratch.collector();
    let path = scratch.logs().join("recreated.log");
    start_tailing(&mut collector, &path, vec![watch(&path, "ERROR")]);
    write_lines(&path, &["ERROR before delete"]);
    assert_eq!(tick_and_take(&mut collector).len(), 1);
    fs::remove_file(&path).expect("delete");
    assert!(tick_and_take(&mut collector).is_empty());

    // WHEN it is recreated with new content
    write_lines(&path, &["ERROR recreated"]);
    let matches = tick_and_take(&mut collector);

    // THEN the new content is reported
    assert_eq!(lines(&matches), ["ERROR recreated"]);
}

#[test]
fn given_a_file_created_after_monitoring_began_when_polled_then_every_line_is_reported() {
    // GIVEN a watch on a path that does not exist yet
    let scratch = Scratch::new();
    let mut collector = scratch.collector();
    let path = scratch.logs().join("created_later.log");
    collector.set_configs(vec![watch(&path, "ERROR")]);
    assert!(tick_and_take(&mut collector).is_empty());

    // WHEN the file appears with content
    write_lines(&path, &["ERROR first", "ERROR second"]);

    // THEN every line in it is new and is reported
    assert_eq!(tick_and_take(&mut collector).len(), 2);
}

// ── Config handling ──────────────────────────────────────────────────────────

#[test]
fn given_a_disabled_config_when_ticked_then_nothing_is_matched() {
    // GIVEN a config with enabled = false
    let scratch = Scratch::new();
    let mut collector = scratch.collector();
    let path = scratch.logs().join("disabled.log");
    let mut config = make_config(&path, "ERROR", "log:disabled", "red");
    config.enabled = false;
    start_tailing(&mut collector, &path, vec![config]);
    write_lines(&path, &["ERROR this should be ignored"]);

    // WHEN it ticks
    // THEN nothing is matched
    assert!(tick_and_take(&mut collector).is_empty());
}

#[test]
fn given_incomplete_configs_when_ticked_then_each_is_skipped() {
    // GIVEN configs with an empty path, an empty pattern and an empty indicator
    let scratch = Scratch::new();
    let mut collector = scratch.collector();
    let path = scratch.logs().join("incomplete.log");
    write_file(&path, "");
    let empty_path = make_config(&path, "ERROR", "log:a", "red");
    let empty_path = thewatcher::collector_config::LogMonitorConfig {
        path: String::new(),
        ..empty_path
    };
    collector.set_configs(vec![
        empty_path,
        make_config(&path, "", "log:b", "red"),
        make_config(&path, "ERROR", "", "red"),
    ]);
    collector.tick();
    collector.take_matches();
    write_lines(&path, &["ERROR something"]);

    // WHEN it ticks
    // THEN none of them reports
    assert!(tick_and_take(&mut collector).is_empty());
}

#[test]
fn given_a_pattern_over_256_bytes_when_ticked_then_the_watch_is_skipped() {
    // GIVEN a 256-byte pattern and a 257-byte pattern that both match the line
    let scratch = Scratch::new();
    let mut collector = scratch.collector();
    let path = scratch.logs().join("long_pattern.log");
    let at_cap = format!("ERROR{}", "y".repeat(251));
    let over_cap = format!("{at_cap}y");
    assert_eq!((at_cap.len(), over_cap.len()), (256, 257));
    start_tailing(
        &mut collector,
        &path,
        vec![
            make_config(&path, &at_cap, "log:cap", "red"),
            make_config(&path, &over_cap, "log:over", "red"),
        ],
    );
    write_lines(&path, &[&format!("ERROR{}", "y".repeat(300))]);

    // WHEN it ticks
    let matches = tick_and_take(&mut collector);

    // THEN the pattern at the cap reports and the one over it is skipped
    assert_eq!(count_for(&matches, "log:cap"), 1);
    assert_eq!(count_for(&matches, "log:over"), 0);
}

#[test]
fn given_a_pattern_the_check_refuses_when_ticked_then_the_watch_is_skipped_and_others_still_run() {
    // GIVEN a nested-quantifier watch and a healthy watch on the same file
    let scratch = Scratch::new();
    let mut collector = scratch.collector();
    let path = scratch.logs().join("refused.log");
    start_tailing(
        &mut collector,
        &path,
        vec![
            make_config(&path, "(a+)+$", "log:bad", "red"),
            make_config(&path, "almost", "log:good", "red"),
        ],
    );
    write_lines(&path, &[&format!("{}! almost", "a".repeat(40))]);

    // WHEN it ticks
    let matches = tick_and_take(&mut collector);

    // THEN it returns promptly with only the healthy watch's match
    assert_eq!(count_for(&matches, "log:bad"), 0);
    assert_eq!(count_for(&matches, "log:good"), 1);
}

#[test]
fn given_an_invalid_regex_when_ticked_then_the_watch_is_skipped_without_panicking() {
    // GIVEN a syntactically invalid regex and a line to read
    let scratch = Scratch::new();
    let mut collector = scratch.collector();
    let path = scratch.logs().join("invalid_regex.log");
    start_tailing(&mut collector, &path, vec![watch(&path, "[unclosed bracket")]);
    write_lines(&path, &["ERROR some line [unclosed bracket"]);

    // WHEN it ticks
    // THEN nothing is matched
    assert!(tick_and_take(&mut collector).is_empty());
}

#[test]
fn given_a_pattern_the_rust_engine_cannot_run_when_ticked_then_only_that_watch_is_skipped() {
    // GIVEN a look-ahead (valid ECMAScript, unsupported by the regex crate) beside a plain watch
    let scratch = Scratch::new();
    let mut collector = scratch.collector();
    let path = scratch.logs().join("lookahead.log");
    start_tailing(
        &mut collector,
        &path,
        vec![
            make_config(&path, "ERROR(?=!)", "log:lookahead", "red"),
            make_config(&path, "ERROR", "log:plain", "red"),
        ],
    );
    write_lines(&path, &["ERROR!"]);

    // WHEN it ticks
    let matches = tick_and_take(&mut collector);

    // THEN the unsupported watch is skipped and the plain one still reports
    assert_eq!(count_for(&matches, "log:lookahead"), 0);
    assert_eq!(count_for(&matches, "log:plain"), 1);
}

#[test]
fn given_a_dropped_watch_when_it_is_configured_again_then_it_starts_at_the_end_of_the_file() {
    // GIVEN two watches that have each read their file
    let scratch = Scratch::new();
    let mut collector = scratch.collector();
    let path_a = scratch.logs().join("path_a.log");
    let path_b = scratch.logs().join("path_b.log");
    append_raw(&path_b, "");
    start_tailing(
        &mut collector,
        &path_a,
        vec![
            make_config(&path_a, "ERROR", "log:a", "red"),
            make_config(&path_b, "ERROR", "log:b", "red"),
        ],
    );
    write_lines(&path_a, &["ERROR from a"]);
    write_lines(&path_b, &["ERROR from b"]);
    assert_eq!(tick_and_take(&mut collector).len(), 2);

    // WHEN watch a is removed, both files grow, and then watch a is configured again
    collector.set_configs(vec![make_config(&path_b, "ERROR", "log:b", "red")]);
    write_lines(&path_a, &["ERROR new from a"]);
    write_lines(&path_b, &["ERROR new from b"]);
    let while_removed = tick_and_take(&mut collector);
    collector.set_configs(vec![
        make_config(&path_a, "ERROR", "log:a", "red"),
        make_config(&path_b, "ERROR", "log:b", "red"),
    ]);
    let after_readding = tick_and_take(&mut collector);
    write_lines(&path_a, &["ERROR newest from a"]);
    let newest = tick_and_take(&mut collector);

    // THEN only watch b reports while a is removed, a's state was dropped so it does not replay
    // what was written meanwhile, b is undisturbed, and a then reports only genuinely new lines
    assert_eq!(count_for(&while_removed, "log:a"), 0);
    assert_eq!(count_for(&while_removed, "log:b"), 1);
    assert!(after_readding.is_empty());
    assert_eq!(lines(&newest), ["ERROR newest from a"]);
}

// ── Partial lines ────────────────────────────────────────────────────────────

#[test]
fn given_an_unterminated_last_line_when_it_is_finished_then_it_matches_once_and_whole() {
    // GIVEN a file ending in a line the writer has not finished
    let scratch = Scratch::new();
    let mut collector = scratch.collector();
    let path = scratch.logs().join("partial.log");
    write_lines(&path, &["INFO started"]);
    append_raw(&path, "ERROR partial");
    collector.set_configs(vec![watch(&path, "ERROR")]);

    // WHEN it ticks before the line is completed, then after
    let before = tick_and_take(&mut collector);
    append_raw(&path, " match\n");
    let after = tick_and_take(&mut collector);
    let again = tick_and_take(&mut collector);

    // THEN the incomplete line is held back, matched once when whole, and not matched again
    assert!(before.is_empty());
    assert_eq!(lines(&after), ["ERROR partial match"]);
    assert!(again.is_empty());
}

#[test]
fn given_a_line_that_stays_unterminated_when_ticked_repeatedly_then_nothing_is_matched() {
    // GIVEN a file ending in an unterminated line
    let scratch = Scratch::new();
    let mut collector = scratch.collector();
    let path = scratch.logs().join("partial_forever.log");
    write_lines(&path, &["INFO started"]);
    append_raw(&path, "ERROR partial");
    collector.set_configs(vec![watch(&path, "ERROR")]);

    // WHEN it ticks several times
    // THEN nothing is matched and nothing breaks
    for _ in 0..3 {
        assert!(tick_and_take(&mut collector).is_empty());
    }
}

#[test]
fn given_a_line_straddling_the_per_tick_byte_cap_when_ticked_twice_then_it_matches_exactly_once() {
    // GIVEN 1023 filler lines of 1 KiB, then a 2000-byte matching line and a short matching line
    let scratch = Scratch::new();
    let mut collector = scratch.collector();
    let path = scratch.logs().join("straddle.log");
    // 1023 * 1024 bytes = 1 MiB - 1 KiB, so the 1 MiB cap lands inside the long line.
    let mut contents = "x".repeat(1023) + "\n";
    contents = contents.repeat(1023);
    let straddling = format!("ERROR straddle{}", "y".repeat(1986));
    contents += &format!("{straddling}\nERROR after\n");
    start_tailing(&mut collector, &path, vec![watch(&path, "ERROR")]);
    append_raw(&path, contents);

    // WHEN it ticks twice, then a third time
    let first = tick_and_take(&mut collector);
    let second = tick_and_take(&mut collector);
    let third = tick_and_take(&mut collector);

    // THEN the first tick stops before the straddling line, the second matches it whole plus the
    // next line, and the third has nothing
    assert!(first.is_empty());
    assert_eq!(lines(&second), [straddling.as_str(), "ERROR after"]);
    assert!(third.is_empty());
}

// ── Per-watch state ──────────────────────────────────────────────────────────

#[test]
fn given_two_indicators_on_one_file_when_lines_are_appended_then_each_sees_every_matching_line() {
    // GIVEN two watches with different patterns on one log file
    let scratch = Scratch::new();
    let mut collector = scratch.collector();
    let path = scratch.logs().join("two_watches.log");
    start_tailing(
        &mut collector,
        &path,
        vec![
            make_config(&path, "ERROR", "log:errors", "red"),
            make_config(&path, "disk", "log:disk", "amber"),
        ],
    );

    // WHEN a line matching both patterns and a line matching one are appended
    write_lines(&path, &["ERROR disk full", "ERROR network down"]);
    let matches = tick_and_take(&mut collector);

    // THEN the first watch reports both lines and the second only the disk line
    assert_eq!(count_for(&matches, "log:errors"), 2);
    assert_eq!(count_for(&matches, "log:disk"), 1);
}

#[test]
fn given_historical_matches_when_monitoring_starts_then_only_new_lines_are_reported() {
    // GIVEN a log file that already holds matching history
    let scratch = Scratch::new();
    let mut collector = scratch.collector();
    let path = scratch.logs().join("history.log");
    write_lines(&path, &["ERROR old 1", "ERROR old 2"]);

    // WHEN monitoring is enabled and polled, then a new line is appended
    collector.set_configs(vec![watch(&path, "ERROR")]);
    let first = tick_and_take(&mut collector);
    write_lines(&path, &["ERROR fresh"]);
    let second = tick_and_take(&mut collector);

    // THEN no historical line is reported, and then only the new one
    assert!(first.is_empty());
    assert_eq!(lines(&second), ["ERROR fresh"]);
}

#[test]
fn given_history_ending_in_an_unfinished_line_when_the_writer_finishes_it_then_it_is_matched_whole() {
    // GIVEN a file that ends in a line the writer has not finished when monitoring starts
    let scratch = Scratch::new();
    let mut collector = scratch.collector();
    let path = scratch.logs().join("history_partial.log");
    write_lines(&path, &["ERROR old"]);
    append_raw(&path, "ERROR half");
    collector.set_configs(vec![watch(&path, "ERROR")]);
    assert!(tick_and_take(&mut collector).is_empty());

    // WHEN the writer finishes that line
    append_raw(&path, " done\n");
    let matches = tick_and_take(&mut collector);

    // THEN the line is evaluated whole, not as a fragment
    assert_eq!(lines(&matches), ["ERROR half done"]);
}

#[test]
fn given_a_watch_added_on_a_tailed_file_when_ticked_then_it_does_not_replay_and_both_see_new_lines() {
    // GIVEN a watch that already tails a file
    let scratch = Scratch::new();
    let mut collector = scratch.collector();
    let path = scratch.logs().join("added_watch.log");
    start_tailing(
        &mut collector,
        &path,
        vec![make_config(&path, "ERROR", "log:first", "red")],
    );
    write_lines(&path, &["ERROR before second watch"]);
    assert_eq!(tick_and_take(&mut collector).len(), 1);

    // WHEN a second watch is configured, then another line is appended
    collector.set_configs(vec![
        make_config(&path, "ERROR", "log:first", "red"),
        make_config(&path, "ERROR", "log:second", "red"),
    ]);
    let after_adding = tick_and_take(&mut collector);
    write_lines(&path, &["ERROR after second watch"]);
    let after_append = tick_and_take(&mut collector);

    // THEN the second watch does not replay the existing line, and both report the new one once
    assert!(after_adding.is_empty());
    assert_eq!(count_for(&after_append, "log:first"), 1);
    assert_eq!(count_for(&after_append, "log:second"), 1);
}

// ── Line endings ─────────────────────────────────────────────────────────────

#[test]
fn given_crlf_lines_when_the_pattern_is_end_anchored_then_the_carriage_return_does_not_defeat_it() {
    // GIVEN a Windows-style log and a pattern anchored at the end of the line
    let scratch = Scratch::new();
    let mut collector = scratch.collector();
    let path = scratch.logs().join("crlf.log");
    start_tailing(&mut collector, &path, vec![watch(&path, "ERROR$")]);

    // WHEN lines ending in CRLF are appended
    append_raw(&path, "disk ERROR\r\nall fine\r\nnet ERROR\r\n");
    let matches = tick_and_take(&mut collector);

    // THEN both ERROR lines match and the reported text has no carriage return
    assert_eq!(lines(&matches), ["disk ERROR", "net ERROR"]);
}

#[test]
fn given_a_blank_line_when_ticked_then_it_is_never_matched() {
    // GIVEN a pattern that matches the empty string
    let scratch = Scratch::new();
    let mut collector = scratch.collector();
    let path = scratch.logs().join("blank.log");
    start_tailing(&mut collector, &path, vec![watch(&path, "x*")]);

    // WHEN blank lines (LF and CRLF) and a real line are appended
    append_raw(&path, "\n\r\nxyz\n");
    let matches = tick_and_take(&mut collector);

    // THEN empty lines are not reported
    assert_eq!(lines(&matches), ["xyz"]);
}

// ── Several files, one failing ───────────────────────────────────────────────

#[test]
fn given_one_unreadable_watch_when_ticked_then_the_other_files_are_still_read() {
    // GIVEN a watch on a directory (not readable as a file) listed before a healthy watch
    let scratch = Scratch::new();
    let mut collector = scratch.collector();
    let broken = scratch.dir("logs/subdir");
    let path = scratch.logs().join("healthy.log");
    start_tailing(
        &mut collector,
        &path,
        vec![watch(&broken, "ERROR"), make_config(&path, "ERROR", "log:ok", "red")],
    );
    write_lines(&path, &["ERROR healthy"]);

    // WHEN it ticks
    let matches = tick_and_take(&mut collector);

    // THEN the healthy file still reports
    assert_eq!(count_for(&matches, "log:ok"), 1);
}

#[test]
fn given_the_collector_as_a_metrics_collector_when_updated_then_it_does_nothing() {
    // GIVEN a log collector used through the Collector trait
    use thewatcher::collectors::Collector;
    let mut collector = LogCollector::new();
    let mut metrics = thewatcher::metrics::SystemMetrics::default();

    // WHEN update is called
    let result = collector.update(&mut metrics);

    // THEN it succeeds and leaves the metrics alone
    assert!(result.is_ok());
    assert_eq!(metrics, thewatcher::metrics::SystemMetrics::default());
    assert_eq!(collector.name(), "log");
}
