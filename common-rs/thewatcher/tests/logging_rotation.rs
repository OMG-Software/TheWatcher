//! Behaviour of size-based rotation of the log file.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use thewatcher::log_settings::{LogLevel, LogSettings};
use thewatcher::logging::Logger;

fn read(path: &Path) -> String {
    fs::read_to_string(path).expect("log file").replace("\r\n", "\n")
}

fn backup(path: &Path, index: u32) -> PathBuf {
    PathBuf::from(format!("{}.{index}", path.display()))
}

/// A logger writing `path` with the console off. Entries written with a
/// message as long as `sample` have one fixed size, so the limit is set to
/// hold `max_entries` of them and half of one more.
fn logger_for(path: &Path, sample: &str, max_entries: u64, max_backups: u32) -> Logger {
    let logger = Logger::with_console(Box::new(io::sink()));
    logger.set_log_file_path(path).expect("open");
    logger.write(LogLevel::Warning, "rotation", sample);
    let entry = fs::metadata(path).expect("size").len();
    fs::remove_file(path).expect("reset");
    logger.set_rotation(entry * max_entries + entry / 2, max_backups);
    // Reopen so the logger counts from the empty file.
    logger.set_log_file_path(path).expect("reopen");
    logger
}

fn write_numbered(logger: &Logger, count: u32) {
    for number in 1..=count {
        logger.write(LogLevel::Warning, "rotation", &format!("entry {number:02}"));
    }
}

#[test]
fn given_a_full_file_when_the_next_entry_arrives_then_the_file_moves_to_dot_one() {
    // GIVEN a log that holds two entries
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("agent.log");
    let logger = logger_for(&path, "entry 01", 2, 3);
    // WHEN a third entry is written
    write_numbered(&logger, 3);
    // THEN the first two are in `.1` and the live file has the third alone
    let first = read(&backup(&path, 1));
    assert!(first.contains("entry 01") && first.contains("entry 02"), "{first:?}");
    let live = read(&path);
    assert!(live.contains("entry 03") && !live.contains("entry 02"), "{live:?}");
    assert!(!backup(&path, 2).exists());
}

#[test]
fn given_existing_backups_when_rotating_then_they_shift_up_and_the_oldest_is_deleted() {
    // GIVEN two backups allowed
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("agent.log");
    let logger = logger_for(&path, "entry 01", 2, 2);
    // WHEN seven entries are written (rotations before entries 3, 5 and 7)
    write_numbered(&logger, 7);
    // THEN `.1` is the newest backup, `.2` the one before, and the oldest is gone
    let first = read(&backup(&path, 1));
    let second = read(&backup(&path, 2));
    assert!(first.contains("entry 05") && first.contains("entry 06"), "{first:?}");
    assert!(second.contains("entry 03") && second.contains("entry 04"), "{second:?}");
    assert!(!backup(&path, 3).exists());
    let live = read(&path);
    assert!(live.contains("entry 07") && !live.contains("entry 06"), "{live:?}");
    for text in [&live, &first, &second] {
        assert!(!text.contains("entry 01"), "{text:?}");
    }
}

#[test]
fn given_no_backups_allowed_when_the_limit_is_reached_then_the_old_content_is_discarded() {
    // GIVEN max_files = 0
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("agent.log");
    let logger = logger_for(&path, "entry 01", 2, 0);
    // WHEN a third entry is written
    write_numbered(&logger, 3);
    // THEN the file holds only that entry and no backup exists
    let live = read(&path);
    assert!(live.contains("entry 03") && !live.contains("entry 01"), "{live:?}");
    assert!(!backup(&path, 1).exists());
}

#[test]
fn given_a_size_of_zero_when_many_entries_are_written_then_the_file_is_never_rotated() {
    // GIVEN rotation switched off (max size 0)
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("agent.log");
    let logger = Logger::with_console(Box::new(io::sink()));
    logger.set_log_file_path(&path).expect("open");
    logger.set_rotation(0, 5);
    // WHEN many entries are written
    write_numbered(&logger, 50);
    logger.finish();
    // THEN they are all in the live file and no backup exists
    assert_eq!(read(&path).matches("entry ").count(), 50);
    assert!(!backup(&path, 1).exists());
}

#[test]
fn given_settings_when_applied_then_rotation_uses_the_size_in_mib_and_the_file_count() {
    // GIVEN settings of 1 MiB and 2 backups applied to a logger
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("agent.log");
    let logger = Logger::with_console(Box::new(io::sink()));
    logger.set_log_file_path(&path).expect("open");
    logger.apply(&LogSettings {
        level: LogLevel::Trace,
        max_size_mib: 1,
        max_files: 2,
    });
    // WHEN a little more than 1 MiB is written in 1 KiB entries
    let message = "x".repeat(1024);
    for _ in 0..1100 {
        logger.write(LogLevel::Info, "rotation", &message);
    }
    logger.finish();
    // THEN the live file stays within the limit and one backup exists
    assert!(fs::metadata(&path).expect("live").len() <= 1024 * 1024);
    assert!(backup(&path, 1).exists());
    assert!(!backup(&path, 3).exists());
}

#[test]
fn given_a_blocked_rotation_when_it_fails_then_the_live_file_is_kept_and_the_failure_is_logged() {
    // GIVEN a backup name that is a non-empty directory, so the rename fails
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("agent.log");
    let logger = logger_for(&path, "entry 01", 2, 1);
    fs::create_dir_all(backup(&path, 1).join("occupied")).expect("blocker");
    // WHEN the limit is passed
    write_numbered(&logger, 3);
    logger.finish();
    // THEN nothing is lost: the live file keeps every entry and says why
    let live = read(&path);
    for number in 1..=3 {
        assert!(live.contains(&format!("entry {number:02}")), "{live:?}");
    }
    assert!(
        live.contains("<WARNING>  thewatcher::logging:  Log rotation failed: rename "),
        "{live:?}"
    );
}
