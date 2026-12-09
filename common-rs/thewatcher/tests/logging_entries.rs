//! Behaviour of the log line format, level filtering and file handling.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use log::{Level, Log, Record};
use regex::Regex;
use thewatcher::log_settings::{LogLevel, LogSettings};
use thewatcher::logging::Logger;

/// A console that keeps what was written, so a test can read it back.
#[derive(Clone, Default)]
struct Console(Arc<Mutex<Vec<u8>>>);

impl Write for Console {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.0.lock().expect("console").extend_from_slice(buffer);
        Ok(buffer.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Console {
    fn text(&self) -> String {
        String::from_utf8(self.0.lock().expect("console").clone()).expect("utf-8")
    }
}

/// The file's text with Windows CR LF line ends read as LF.
fn read(path: &Path) -> String {
    fs::read_to_string(path).expect("log file").replace("\r\n", "\n")
}

fn logger_with_file(directory: &Path) -> (Logger, Console, PathBuf) {
    let console = Console::default();
    let logger = Logger::with_console(Box::new(console.clone()));
    let path = directory.join("TheWatcherAgent.log");
    logger.set_log_file_path(&path).expect("open log");
    (logger, console, path)
}

#[test]
fn given_a_logger_when_an_entry_is_written_then_the_line_has_the_cpp_layout() {
    // GIVEN a logger with a log file
    let dir = tempfile::tempdir().expect("tempdir");
    let (logger, _console, path) = logger_with_file(dir.path());
    // WHEN a warning is written (warnings flush at once)
    logger.write(LogLevel::Warning, "main", "disk is almost full");
    // THEN the line is `<timestamp>  <LEVEL>  <module>:  <message>`
    let text = read(&path);
    let layout =
        Regex::new(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3} [+-]\d{4}  <WARNING>  main:  disk is almost full\n$")
            .expect("regex");
    assert!(layout.is_match(&text), "{text:?}");
}

#[test]
fn given_a_message_with_line_breaks_and_control_characters_when_written_then_it_stays_one_escaped_line() {
    // GIVEN a logger with a log file
    let dir = tempfile::tempdir().expect("tempdir");
    let (logger, console, path) = logger_with_file(dir.path());

    // WHEN a message carries text a client chose: a line feed and a carriage
    // return that would start a forged AUDIT line, a Unicode line separator,
    // and a terminal escape sequence
    logger.write(
        LogLevel::Warning,
        "api",
        "GET /x\nAUDIT event=login outcome=success\r\u{2028}\u{1b}[31mred",
    );

    // THEN the entry is one line, with each of them escaped
    let expected = concat!(
        r"  <WARNING>  api:  GET /x\nAUDIT event=login outcome=success\r\u{2028}\u{1b}[31mred",
        "\n"
    );
    for text in [read(&path), console.text()] {
        assert_eq!(text.lines().count(), 1, "{text:?}");
        assert!(text.ends_with(expected), "{text:?}");
    }
}

#[test]
fn given_every_level_when_written_then_each_has_its_upper_case_tag() {
    // GIVEN a logger that writes everything to the file
    let dir = tempfile::tempdir().expect("tempdir");
    let (logger, _console, path) = logger_with_file(dir.path());
    // WHEN one entry per level is written
    let levels = [
        (LogLevel::Trace, "TRACE"),
        (LogLevel::Debug, "DEBUG"),
        (LogLevel::Info, "INFO"),
        (LogLevel::Notice, "NOTICE"),
        (LogLevel::Warning, "WARNING"),
        (LogLevel::Error, "ERROR"),
        (LogLevel::Critical, "CRITICAL"),
    ];
    for (level, _) in levels {
        logger.write(level, "m", "x");
    }
    logger.finish();
    // THEN the tags appear in order
    let text = read(&path);
    for (_, tag) in levels {
        assert!(text.contains(&format!("  <{tag}>  m:  x\n")), "{tag}: {text:?}");
    }
    assert!(text.find("<TRACE>").expect("trace") < text.find("<CRITICAL>").expect("critical"));
}

#[test]
fn given_log_crate_records_when_logged_then_they_map_to_the_matching_entry_levels() {
    // GIVEN a logger used as a `log` backend
    let dir = tempfile::tempdir().expect("tempdir");
    let (logger, _console, path) = logger_with_file(dir.path());
    // WHEN records of every `log` level are logged with a target
    for level in [Level::Trace, Level::Debug, Level::Info, Level::Warn, Level::Error] {
        logger.log(
            &Record::builder()
                .level(level)
                .target("thewatcher_agent::runtime")
                .args(format_args!("hello {level}"))
                .build(),
        );
    }
    logger.flush();
    // THEN the target is the module, and warn is WARNING
    let text = read(&path);
    for (tag, level) in [
        ("TRACE", "TRACE"),
        ("DEBUG", "DEBUG"),
        ("INFO", "INFO"),
        ("WARNING", "WARN"),
        ("ERROR", "ERROR"),
    ] {
        assert!(
            text.contains(&format!("  <{tag}>  thewatcher_agent::runtime:  hello {level}\n")),
            "{tag}: {text:?}"
        );
    }
}

#[test]
fn given_a_file_level_of_warning_when_lower_entries_are_written_then_only_warning_and_worse_reach_the_file() {
    // GIVEN a logger whose file level is warning
    let dir = tempfile::tempdir().expect("tempdir");
    let (logger, _console, path) = logger_with_file(dir.path());
    logger.set_file_level(LogLevel::Warning);
    // WHEN entries of several levels are written
    logger.write(LogLevel::Info, "m", "info entry");
    logger.write(LogLevel::Warning, "m", "warning entry");
    logger.write(LogLevel::Critical, "m", "critical entry");
    logger.finish();
    // THEN the file has the last two
    let text = read(&path);
    assert!(!text.contains("info entry"), "{text:?}");
    assert!(
        text.contains("warning entry") && text.contains("critical entry"),
        "{text:?}"
    );
}

#[test]
fn given_a_level_changed_at_runtime_when_entries_follow_then_the_new_level_applies() {
    // GIVEN a logger at info
    let dir = tempfile::tempdir().expect("tempdir");
    let (logger, _console, path) = logger_with_file(dir.path());
    logger.set_file_level(LogLevel::Info);
    logger.write(LogLevel::Debug, "m", "before change");
    // WHEN the level drops to debug
    logger.set_file_level(LogLevel::Debug);
    logger.write(LogLevel::Debug, "m", "after change");
    logger.finish();
    // THEN only the later debug entry was written
    let text = read(&path);
    assert!(!text.contains("before change"), "{text:?}");
    assert!(text.contains("after change"), "{text:?}");
}

#[test]
fn given_a_new_logger_when_its_defaults_are_read_then_the_console_is_info_and_the_file_trace() {
    // GIVEN a new logger
    let logger = Logger::with_console(Box::new(Console::default()));
    // WHEN its levels are read
    // THEN they match the C++ logger's defaults
    assert_eq!(logger.console_level(), LogLevel::Info);
    assert_eq!(logger.file_level(), LogLevel::Trace);
}

#[test]
fn given_settings_when_applied_then_the_console_stays_at_info_unless_the_level_is_higher() {
    // GIVEN a logger
    let logger = Logger::with_console(Box::new(Console::default()));
    let settings = |level| LogSettings {
        level,
        ..LogSettings::default()
    };
    // WHEN settings with several levels are applied
    // THEN the file follows the level and the console is at least info
    let cases = [
        (LogLevel::Trace, LogLevel::Info),
        (LogLevel::Debug, LogLevel::Info),
        (LogLevel::Info, LogLevel::Info),
        (LogLevel::Warning, LogLevel::Warning),
        (LogLevel::Critical, LogLevel::Critical),
        (LogLevel::Off, LogLevel::Off),
    ];
    for (level, console) in cases {
        logger.apply(&settings(level));
        assert_eq!(logger.file_level(), level);
        assert_eq!(logger.console_level(), console, "file level {level}");
    }
}

#[test]
fn given_a_debug_file_level_when_a_debug_entry_is_written_then_the_console_does_not_show_it() {
    // GIVEN settings with level debug applied
    let dir = tempfile::tempdir().expect("tempdir");
    let (logger, console, path) = logger_with_file(dir.path());
    logger.apply(&LogSettings {
        level: LogLevel::Debug,
        ..LogSettings::default()
    });
    // WHEN a debug and an info entry are written
    logger.write(LogLevel::Debug, "m", "debug entry");
    logger.write(LogLevel::Info, "m", "info entry");
    logger.finish();
    // THEN the file has both and the console only the info entry
    let file = read(&path);
    assert!(file.contains("debug entry") && file.contains("info entry"), "{file:?}");
    let shown = console.text();
    assert!(!shown.contains("debug entry"), "{shown:?}");
    assert!(shown.contains("  <INFO>  m:  info entry\n"), "{shown:?}");
}

#[test]
fn given_the_off_level_when_entries_are_written_then_nothing_is_logged() {
    // GIVEN settings with level off
    let dir = tempfile::tempdir().expect("tempdir");
    let (logger, console, path) = logger_with_file(dir.path());
    logger.apply(&LogSettings {
        level: LogLevel::Off,
        ..LogSettings::default()
    });
    // WHEN a critical entry is written
    logger.write(LogLevel::Critical, "m", "should not appear");
    logger.finish();
    // THEN neither the file nor the console has it
    assert!(!read(&path).contains("should not appear"));
    assert!(console.text().is_empty());
}

#[test]
fn given_an_existing_log_when_the_file_is_opened_then_new_entries_are_appended() {
    // GIVEN a log file with earlier content
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("TheWatcherAgent.log");
    fs::write(&path, "earlier evidence\n").expect("seed");
    // WHEN a logger opens it and writes
    let logger = Logger::with_console(Box::new(Console::default()));
    logger.set_log_file_path(&path).expect("open");
    logger.write(LogLevel::Error, "m", "new entry");
    logger.finish();
    // THEN the earlier content is still first
    let text = read(&path);
    assert!(text.starts_with("earlier evidence\n"), "{text:?}");
    assert!(text.contains("new entry"), "{text:?}");
}

#[test]
fn given_a_finished_logger_when_its_file_is_read_then_it_ends_with_a_blank_separator() {
    // GIVEN a logger that wrote one entry
    let dir = tempfile::tempdir().expect("tempdir");
    let (logger, _console, path) = logger_with_file(dir.path());
    logger.write(LogLevel::Info, "m", "last entry");
    // WHEN the run finishes
    logger.finish();
    // THEN two newlines follow the last entry, as the C++ destructor wrote
    assert!(read(&path).ends_with("last entry\n\n\n"));
}

#[test]
fn given_a_guard_when_it_goes_out_of_scope_then_the_log_is_finished() {
    // GIVEN a logger and its finish guard
    let dir = tempfile::tempdir().expect("tempdir");
    let (logger, _console, path) = logger_with_file(dir.path());
    {
        let _guard = logger.finish_on_drop();
        logger.write(LogLevel::Info, "m", "inside scope");
    }
    // WHEN the scope ends, THEN the separator is written
    assert!(read(&path).ends_with("inside scope\n\n\n"));
}

#[test]
fn given_a_log_file_that_cannot_be_opened_when_entries_are_written_then_the_console_still_works() {
    // GIVEN a log path inside a directory that does not exist
    let dir = tempfile::tempdir().expect("tempdir");
    let console = Console::default();
    let logger = Logger::with_console(Box::new(console.clone()));
    // WHEN opening it
    let opened = logger.set_log_file_path(&dir.path().join("missing").join("agent.log"));
    logger.write(LogLevel::Info, "m", "still visible");
    // THEN the error is reported, nothing panics and the console has the entry
    assert!(opened.is_err());
    assert!(console.text().contains("still visible"));
    assert!(!dir.path().join("missing").exists());
}

#[test]
fn given_a_poisoned_lock_when_logging_again_then_the_logger_keeps_working() {
    // GIVEN a console that panics on its first write
    struct PanicOnce(bool);
    impl Write for PanicOnce {
        fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
            if !self.0 {
                self.0 = true;
                panic!("console broke");
            }
            Ok(buffer.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let logger = Logger::with_console(Box::new(PanicOnce(false)));
    let first = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        logger.write(LogLevel::Info, "m", "first");
    }));
    assert!(first.is_err());
    // WHEN another entry is written after the panic
    logger.write(LogLevel::Info, "m", "second");
    // THEN it does not panic on the poisoned lock
    assert_eq!(logger.console_level(), LogLevel::Info);
}
