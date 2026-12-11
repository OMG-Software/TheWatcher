//! Shared helpers for the log collector tests: temp directories, files and configs.
#![allow(dead_code)] // each test crate uses a different subset

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use tempfile::TempDir;
use thewatcher::collector_config::LogMonitorConfig;
use thewatcher::collectors::log::LogCollector;
use thewatcher::proto::LogMatch;

/// A scratch directory removed on drop, holding one `logs` directory.
pub struct Scratch {
    root: TempDir,
}

impl Scratch {
    pub fn new() -> Self {
        Self {
            root: tempfile::tempdir().expect("a temp directory"),
        }
    }

    /// A directory under the scratch root, created on demand.
    pub fn dir(&self, name: &str) -> PathBuf {
        let dir = self.root.path().join(name);
        fs::create_dir_all(&dir).expect("create a test directory");
        dir
    }

    /// The `logs` directory the behavioural tests allow.
    pub fn logs(&self) -> PathBuf {
        self.dir("logs")
    }

    /// A collector that may read the `logs` directory.
    pub fn collector(&self) -> LogCollector {
        let mut collector = LogCollector::new();
        collector.set_allowed_dirs(vec![self.logs()]);
        collector
    }
}

pub fn make_config(path: &Path, pattern: &str, indicator: &str, severity: &str) -> LogMonitorConfig {
    LogMonitorConfig {
        path: path.to_string_lossy().into_owned(),
        pattern: pattern.to_string(),
        indicator_name: indicator.to_string(),
        severity: severity.to_string(),
        ..LogMonitorConfig::default()
    }
}

/// A red watch labelled "log:test".
pub fn watch(path: &Path, pattern: &str) -> LogMonitorConfig {
    make_config(path, pattern, "log:test", "red")
}

/// Appends bytes exactly as given (no trailing newline added).
pub fn append_raw(path: &Path, text: impl AsRef<[u8]>) {
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .expect("open for append");
    file.write_all(text.as_ref()).expect("append");
}

pub fn write_lines(path: &Path, lines: &[&str]) {
    for line in lines {
        append_raw(path, format!("{line}\n"));
    }
}

/// Replaces the file's contents (truncating it).
pub fn write_file(path: &Path, contents: impl AsRef<[u8]>) {
    fs::write(path, contents).expect("write the file");
}

/// Creates the (empty) file, configures the collector and polls once. A watch
/// starts at the end of an existing file (#90), so content written after this
/// call is what the tests expect to see.
pub fn start_tailing(collector: &mut LogCollector, path: &Path, configs: Vec<LogMonitorConfig>) {
    append_raw(path, "");
    collector.set_configs(configs);
    collector.tick();
    collector.take_matches();
}

pub fn tick_and_take(collector: &mut LogCollector) -> Vec<LogMatch> {
    collector.tick();
    collector.take_matches()
}

pub fn lines(matches: &[LogMatch]) -> Vec<&str> {
    matches.iter().map(|m| m.matched_line.as_str()).collect()
}

pub fn count_for(matches: &[LogMatch], indicator: &str) -> usize {
    matches.iter().filter(|m| m.indicator_name == indicator).count()
}

/// Creates a symlink to a file, or says why it cannot (Windows without the
/// privilege, or developer mode) so the caller can skip the scenario.
pub fn try_symlink_file(target: &Path, link: &Path) -> bool {
    let _ = fs::remove_file(link);
    #[cfg(unix)]
    let result = std::os::unix::fs::symlink(target, link);
    #[cfg(windows)]
    let result = std::os::windows::fs::symlink_file(target, link);
    report_symlink(result)
}

/// Creates a symlink to a directory; see [`try_symlink_file`].
pub fn try_symlink_dir(target: &Path, link: &Path) -> bool {
    let _ = fs::remove_dir(link);
    #[cfg(unix)]
    let result = std::os::unix::fs::symlink(target, link);
    #[cfg(windows)]
    let result = std::os::windows::fs::symlink_dir(target, link);
    report_symlink(result)
}

fn report_symlink(result: std::io::Result<()>) -> bool {
    match result {
        Ok(()) => true,
        Err(error) => {
            eprintln!("SKIPPED: this host refuses to create symlinks ({error}); the scenario cannot run here");
            false
        }
    }
}
