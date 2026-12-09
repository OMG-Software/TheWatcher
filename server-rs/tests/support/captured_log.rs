//! Redirects the process-wide log file to a scratch file while a test runs,
//! so the test can read back what was logged. The logger is global, so
//! holders are serialised.

use std::cell::Cell;
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use thewatcher::log_settings::LogLevel;

static LOG_LOCK: Mutex<()> = Mutex::new(());

pub struct CapturedLog {
    path: PathBuf,
    settle_count: Cell<u32>,
    _dir: tempfile::TempDir,
    _guard: MutexGuard<'static, ()>,
}

impl CapturedLog {
    /// Captures entries at notice and above (warnings and errors included).
    pub fn new() -> Self {
        let guard = LOG_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
        let dir = tempfile::tempdir().expect("a temporary directory");
        let path = dir.path().join("captured.log");
        let logger = thewatcher::logging::install();
        logger.set_file_level(LogLevel::Notice);
        logger.set_log_file_path(&path).expect("redirect the log file");
        Self {
            path,
            settle_count: Cell::new(0),
            _dir: dir,
            _guard: guard,
        }
    }

    pub fn read(&self) -> String {
        std::fs::read_to_string(&self.path).unwrap_or_default()
    }

    /// Writes a marker and checks it arrived: entries at notice and above are
    /// written synchronously, so everything logged earlier is in the file too.
    pub fn settle(&self) {
        self.settle_count.set(self.settle_count.get() + 1);
        let marker = format!("test-settle-marker-{}", self.settle_count.get());
        thewatcher::logging::install().write(LogLevel::Notice, "settle", &marker);
        assert!(self.read().contains(&marker));
    }

    /// True once the log contains `needle` (for entries another thread writes).
    pub fn eventually_contains(&self, needle: &str) -> bool {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if self.read().contains(needle) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        false
    }
}

impl Drop for CapturedLog {
    fn drop(&mut self) {
        // Close the scratch file before its directory goes away.
        thewatcher::logging::install().finish();
    }
}
