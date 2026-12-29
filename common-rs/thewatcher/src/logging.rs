//! The agent's log: a `log` crate backend that writes the console and a
//! rotating log file (port of `common/SingleLog.hpp` as the agent uses it).
//! Everything else in the crate logs through the `log` macros only.
//!
//! ## Levels
//!
//! The eight C++ levels order as `Trace < Debug < Info < Notice < Warning <
//! Error < Critical < Off`. The `log` crate has five, so records map as:
//!
//! | `log` level | entry level | tag in the file |
//! |-------------|-------------|-----------------|
//! | `Trace`     | trace       | `TRACE`         |
//! | `Debug`     | debug       | `DEBUG`         |
//! | `Info`      | info        | `INFO`          |
//! | `Warn`      | warning     | `WARNING`       |
//! | `Error`     | error       | `ERROR`         |
//!
//! `NOTICE` and `CRITICAL` entries exist only through [`Logger::write`], which
//! the process shell uses for fatal startup failures. A configured threshold
//! of `notice` therefore shows warnings and worse, and `critical` shows
//! critical entries only; `off` turns the file (and so the console) off.
//!
//! ## File format
//!
//! One line per entry, as the C++ logger wrote it:
//!
//! ```text
//! 2026-11-27 21:57:25.107 +0000  <INFO>  module:  message
//! ```
//!
//! The file is opened for appending, so a restart keeps earlier entries. When
//! the next entry would take it above the size limit, `<log>` becomes
//! `<log>.1`, `<log>.1` becomes `<log>.2` and so on up to the backup count;
//! the oldest is deleted. On Windows every line ends in CR LF, as the C++
//! text-mode stream wrote it.

use std::borrow::Cow;
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, OnceLock};

use log::{Level, LevelFilter, Log, Metadata, Record};

use crate::log_settings::{LogLevel, LogSettings};

/// Size of the write buffer in front of the log file (as in the C++ logger).
const FILE_BUFFER_BYTES: usize = 10240;
/// Entries below notice are flushed after this many writes; notice and worse
/// are flushed at once.
const LOW_SEVERITY_FLUSH_INTERVAL: usize = 100;
/// The module name on the entry the logger writes about its own failures.
const SELF_MODULE: &str = "thewatcher::logging";

/// The log file beside the config file: the config's directory, or the
/// current directory when the config path has none (as `main.cpp` does).
pub fn log_path_for_config(config_path: &Path, filename: &str) -> PathBuf {
    match config_path.parent() {
        Some(directory) if !directory.as_os_str().is_empty() => directory.join(filename),
        _ => std::env::current_dir().unwrap_or_default().join(filename),
    }
}

/// The log file in `log_dir` (`--log-dir`) when given, else beside the config
/// file ([`log_path_for_config`]).
pub fn log_path(log_dir: Option<&str>, config_path: &Path, filename: &str) -> PathBuf {
    match log_dir {
        Some(directory) => Path::new(directory).join(filename),
        None => log_path_for_config(config_path, filename),
    }
}

/// The `log` crate filter that lets exactly the records at or above `level`
/// through. Notice has no `log` level, so it shares warning's.
pub fn level_filter(level: LogLevel) -> LevelFilter {
    match level {
        LogLevel::Trace => LevelFilter::Trace,
        LogLevel::Debug => LevelFilter::Debug,
        LogLevel::Info => LevelFilter::Info,
        LogLevel::Notice | LogLevel::Warning => LevelFilter::Warn,
        LogLevel::Error | LogLevel::Critical => LevelFilter::Error,
        LogLevel::Off => LevelFilter::Off,
    }
}

fn entry_level(level: Level) -> LogLevel {
    match level {
        Level::Trace => LogLevel::Trace,
        Level::Debug => LogLevel::Debug,
        Level::Info => LogLevel::Info,
        Level::Warn => LogLevel::Warning,
        Level::Error => LogLevel::Error,
    }
}

fn level_tag(level: LogLevel) -> &'static str {
    match level {
        LogLevel::Trace => "TRACE",
        LogLevel::Debug => "DEBUG",
        LogLevel::Info => "INFO",
        LogLevel::Notice => "NOTICE",
        LogLevel::Warning => "WARNING",
        LogLevel::Error => "ERROR",
        LogLevel::Critical => "CRITICAL",
        LogLevel::Off => "OFF",
    }
}

/// A local date and time with its offset from UTC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalTime {
    pub year: i32,
    pub month: u32,
    pub day: u32,
    pub hour: u32,
    pub minute: u32,
    pub second: u32,
    pub millisecond: u32,
    /// Minutes east of UTC.
    pub utc_offset_minutes: i32,
}

impl LocalTime {
    /// `YYYY-MM-DD HH:mm:ss.mmm +ZZZZ`, as the C++ logger prints it.
    pub fn format(&self) -> String {
        let sign = if self.utc_offset_minutes < 0 { '-' } else { '+' };
        let offset = self.utc_offset_minutes.unsigned_abs();
        format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}.{:03} {sign}{:02}{:02}",
            self.year,
            self.month,
            self.day,
            self.hour,
            self.minute,
            self.second,
            self.millisecond,
            offset / 60,
            offset % 60,
        )
    }

    /// UTC time for `secs` seconds and `millisecond` since the Unix epoch.
    #[cfg(any(unix, test))]
    pub fn from_unix_utc(secs: u64, millisecond: u32) -> Self {
        // Days since 1970-01-01 to a civil date (Howard Hinnant's algorithm).
        let days = (secs / 86_400) as i64 + 719_468;
        let era = days.div_euclid(146_097);
        let day_of_era = days.rem_euclid(146_097);
        let year_of_era = (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
        let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
        let month_index = (5 * day_of_year + 2) / 153;
        let month = if month_index < 10 {
            month_index + 3
        } else {
            month_index - 9
        };
        let year = year_of_era + era * 400 + i64::from(month <= 2);
        let seconds_of_day = secs % 86_400;
        Self {
            year: year as i32,
            month: month as u32,
            day: (day_of_year - (153 * month_index + 2) / 5 + 1) as u32,
            hour: (seconds_of_day / 3600) as u32,
            minute: (seconds_of_day % 3600 / 60) as u32,
            second: (seconds_of_day % 60) as u32,
            millisecond,
            utc_offset_minutes: 0,
        }
    }

    #[cfg(unix)]
    pub fn now() -> Self {
        use std::time::{SystemTime, UNIX_EPOCH};

        let since_epoch = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
        let secs = since_epoch.as_secs();
        let millisecond = since_epoch.subsec_millis();
        let time = secs as libc::time_t;
        // SAFETY: `tm` is plain data for which all-zero is valid.
        let mut tm: libc::tm = unsafe { std::mem::zeroed() };
        // SAFETY: both pointers are valid for the call; localtime_r writes only into `tm`.
        if unsafe { libc::localtime_r(&time, &mut tm) }.is_null() {
            return Self::from_unix_utc(secs, millisecond);
        }
        Self {
            year: tm.tm_year + 1900,
            month: (tm.tm_mon + 1) as u32,
            day: tm.tm_mday as u32,
            hour: tm.tm_hour as u32,
            minute: tm.tm_min as u32,
            second: tm.tm_sec as u32,
            millisecond,
            utc_offset_minutes: (tm.tm_gmtoff / 60) as i32,
        }
    }

    #[cfg(windows)]
    pub fn now() -> Self {
        use windows_sys::Win32::Foundation::SYSTEMTIME;
        use windows_sys::Win32::System::SystemInformation::GetLocalTime;
        use windows_sys::Win32::System::Time::{GetTimeZoneInformation, TIME_ZONE_INFORMATION};

        // GetTimeZoneInformation's return values (windows-sys has no names for them).
        const TIME_ZONE_ID_STANDARD: u32 = 1;
        const TIME_ZONE_ID_DAYLIGHT: u32 = 2;

        // SAFETY: both structs are plain data for which all-zero is valid.
        let mut time: SYSTEMTIME = unsafe { std::mem::zeroed() };
        // SAFETY: as above.
        let mut zone: TIME_ZONE_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: each pointer is valid for the call and the call only writes through it.
        let zone_id = unsafe {
            GetLocalTime(&mut time);
            GetTimeZoneInformation(&mut zone)
        };
        // Windows reports the offset as UTC minus local time, in minutes.
        let bias = zone.Bias
            + match zone_id {
                TIME_ZONE_ID_STANDARD => zone.StandardBias,
                TIME_ZONE_ID_DAYLIGHT => zone.DaylightBias,
                _ => 0,
            };
        Self {
            year: i32::from(time.wYear),
            month: u32::from(time.wMonth),
            day: u32::from(time.wDay),
            hour: u32::from(time.wHour),
            minute: u32::from(time.wMinute),
            second: u32::from(time.wSecond),
            millisecond: u32::from(time.wMilliseconds),
            utc_offset_minutes: -bias,
        }
    }
}

/// One entry: `<timestamp>  <LEVEL>  <module>:  <message>` and a newline.
pub fn format_entry(time: &LocalTime, level: LogLevel, module: &str, message: &str) -> String {
    format!(
        "{}  <{}>  {}:  {}\n",
        time.format(),
        level_tag(level),
        one_line(module),
        one_line(message)
    )
}

/// The text with every control character, and the Unicode line and paragraph
/// separators, written as its Rust escape (`\n`, `\r`, `\u{1b}`), so that one
/// entry is always one line. Messages often hold text a client chose (a
/// request path, a username), and a line feed in it would start a line that
/// looks like an entry of its own, such as a forged AUDIT line; an escape
/// sequence would drive the terminal showing the console. Done here, for every
/// entry, so no call site can forget it. Text with nothing to escape is not
/// copied.
fn one_line(text: &str) -> Cow<'_, str> {
    let needs_escape = |c: char| c.is_control() || c == '\u{2028}' || c == '\u{2029}';
    if !text.chars().any(needs_escape) {
        return Cow::Borrowed(text);
    }
    let mut escaped = String::with_capacity(text.len() + 8);
    for c in text.chars() {
        if needs_escape(c) {
            escaped.extend(c.escape_default());
        } else {
            escaped.push(c);
        }
    }
    Cow::Owned(escaped)
}

/// The text as it is written to the file: CR LF line ends on Windows.
fn disk_text(text: &str) -> Cow<'_, str> {
    if cfg!(windows) {
        Cow::Owned(text.replace('\n', "\r\n"))
    } else {
        Cow::Borrowed(text)
    }
}

/// Bytes the text occupies in the file.
fn on_disk_size(text: &str) -> u64 {
    let newlines = if cfg!(windows) {
        text.bytes().filter(|&byte| byte == b'\n').count()
    } else {
        0
    };
    (text.len() + newlines) as u64
}

fn backup_path(path: &Path, index: u32) -> PathBuf {
    let mut name: OsString = path.as_os_str().to_owned();
    name.push(format!(".{index}"));
    PathBuf::from(name)
}

fn remove_if_exists(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

/// Moves `<path>.N-1` to `<path>.N` and so on, then the live file to
/// `<path>.1`. The oldest backup is deleted first.
fn shift_backups(path: &Path, max_backups: u32) -> io::Result<()> {
    remove_if_exists(&backup_path(path, max_backups))?;
    for index in (1..max_backups).rev() {
        let from = backup_path(path, index);
        if from.exists() {
            fs::rename(&from, backup_path(path, index + 1))?;
        }
    }
    fs::rename(path, backup_path(path, 1))
}

struct LogFile {
    writer: BufWriter<File>,
    /// Bytes in the file, counting what is still buffered.
    bytes: u64,
}

struct State {
    console: Box<dyn Write + Send>,
    console_level: LogLevel,
    file_level: LogLevel,
    path: Option<PathBuf>,
    file: Option<LogFile>,
    /// 0 disables rotation.
    max_bytes: u64,
    max_backups: u32,
    /// After a failed rotation, try again once the file reaches this size.
    retry_bytes: u64,
    low_severity_since_flush: usize,
}

impl State {
    /// Opens the log file for appending, or truncating after a rotation.
    /// Without a file the entries go to the console only.
    fn open_file(&mut self, truncate: bool) -> io::Result<()> {
        // Dropping the old writer flushes it and closes the file.
        self.file = None;
        let Some(path) = self.path.as_deref() else {
            return Ok(());
        };
        let mut options = OpenOptions::new();
        options.create(true);
        if truncate {
            options.write(true).truncate(true);
        } else {
            options.append(true);
        }
        let file = options.open(path)?;
        let bytes = file.metadata().map_or(0, |metadata| metadata.len());
        self.file = Some(LogFile {
            writer: BufWriter::with_capacity(FILE_BUFFER_BYTES, file),
            bytes,
        });
        Ok(())
    }

    /// Moves the live file aside and starts a new one. A failure never
    /// truncates the live file: the logger keeps appending, says so in the
    /// log and tries again after another full size limit.
    fn rotate(&mut self) {
        let Some(path) = self.path.clone() else {
            return;
        };
        self.file = None;
        let result = if self.max_backups == 0 {
            remove_if_exists(&path).map_err(|error| format!("remove {}: {error}", path.display()))
        } else {
            shift_backups(&path, self.max_backups).map_err(|error| format!("rename {}: {error}", path.display()))
        };
        let Err(failure) = result else {
            self.retry_bytes = 0;
            // A file that cannot be reopened leaves the logger console-only.
            let _ = self.open_file(true);
            return;
        };
        let _ = self.open_file(false);
        let current = self.file.as_ref().map_or(0, |file| file.bytes);
        self.retry_bytes = current + self.max_bytes;
        let line = format_entry(
            &LocalTime::now(),
            LogLevel::Warning,
            SELF_MODULE,
            &format!("Log rotation failed: {failure}"),
        );
        if let Some(file) = self.file.as_mut() {
            let _ = file.writer.write_all(disk_text(&line).as_bytes());
            let _ = file.writer.flush();
            file.bytes += on_disk_size(&line);
        }
    }

    fn write_file(&mut self, line: &str, flush: bool) {
        let size = on_disk_size(line);
        let current = match self.file.as_ref() {
            Some(file) => file.bytes,
            None => return,
        };
        if self.max_bytes > 0 && current > 0 && current + size > self.max_bytes && current >= self.retry_bytes {
            self.rotate();
        }
        let Some(file) = self.file.as_mut() else {
            return;
        };
        let _ = file.writer.write_all(disk_text(line).as_bytes());
        file.bytes += size;
        self.low_severity_since_flush += 1;
        if flush || self.low_severity_since_flush >= LOW_SEVERITY_FLUSH_INTERVAL {
            let _ = file.writer.flush();
            self.low_severity_since_flush = 0;
        }
    }

    fn write(&mut self, level: LogLevel, module: &str, message: &str) {
        let line = format_entry(&LocalTime::now(), level, module, message);
        let flush = level >= LogLevel::Notice;
        if self.console_level <= level {
            // A console that is gone (a service has none) must not stop logging.
            let _ = self.console.write_all(line.as_bytes());
            if flush {
                let _ = self.console.flush();
            }
        }
        if self.file_level <= level {
            self.write_file(&line, flush);
        }
    }

    /// The most verbose `log` filter either sink needs.
    fn max_filter(&self) -> LevelFilter {
        level_filter(self.console_level.min(self.file_level))
    }
}

/// The agent's logger. [`install`] makes the process-wide one; tests make their
/// own with [`Logger::new`].
pub struct Logger {
    state: Mutex<State>,
}

impl Default for Logger {
    fn default() -> Self {
        Self::new()
    }
}

impl Logger {
    /// A logger that writes the console at info and has no file yet. The file
    /// level starts at trace so that the file sees everything once it is set.
    pub fn new() -> Self {
        Self::with_console(Box::new(io::stdout()))
    }

    /// Like [`Logger::new`] but writing console entries to `console`.
    pub fn with_console(console: Box<dyn Write + Send>) -> Self {
        Self {
            state: Mutex::new(State {
                console,
                console_level: LogLevel::Info,
                file_level: LogLevel::Trace,
                path: None,
                file: None,
                max_bytes: 0,
                max_backups: 0,
                retry_bytes: 0,
                low_severity_since_flush: 0,
            }),
        }
    }

    // A panic while logging must not silence every later entry.
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Keeps the `log` crate's global filter at what the sinks need, so
    /// disabled records cost nothing. Only the installed logger drives it.
    fn sync_max_level(&self, state: &State) {
        if GLOBAL.get().is_some_and(|installed| std::ptr::eq(installed, self)) {
            log::set_max_level(state.max_filter());
        }
    }

    pub fn console_level(&self) -> LogLevel {
        self.lock().console_level
    }

    pub fn file_level(&self) -> LogLevel {
        self.lock().file_level
    }

    pub fn set_console_level(&self, level: LogLevel) {
        let mut state = self.lock();
        state.console_level = level;
        self.sync_max_level(&state);
    }

    pub fn set_file_level(&self, level: LogLevel) {
        let mut state = self.lock();
        state.file_level = level;
        self.sync_max_level(&state);
    }

    /// Rotates when an entry would take the file above `max_bytes` (0: never)
    /// and keeps `max_backups` older files (0: the old content is discarded).
    pub fn set_rotation(&self, max_bytes: u64, max_backups: u32) {
        let mut state = self.lock();
        state.max_bytes = max_bytes;
        state.max_backups = max_backups;
    }

    /// Applies a config's file level and rotation. The console stays at info
    /// unless the operator asked for less.
    pub fn apply(&self, settings: &LogSettings) {
        let mut state = self.lock();
        state.file_level = settings.level;
        state.console_level = settings.level.max(LogLevel::Info);
        state.max_bytes = settings.max_size_bytes();
        state.max_backups = settings.max_files;
        self.sync_max_level(&state);
    }

    /// Opens `path` for appending; existing content is kept so a restart never
    /// erases earlier evidence. If the file cannot be opened the logger keeps
    /// writing the console only and the error is returned.
    pub fn set_log_file_path(&self, path: &Path) -> io::Result<()> {
        let mut state = self.lock();
        state.path = Some(path.to_path_buf());
        state.open_file(false)
    }

    /// Writes one entry at `level` to every sink whose level allows it.
    pub fn write(&self, level: LogLevel, module: &str, message: &str) {
        self.lock().write(level, module, message);
    }

    /// Writes the blank line that ends a run and closes the file.
    pub fn finish(&self) {
        let mut state = self.lock();
        if let Some(mut file) = state.file.take() {
            let _ = file.writer.write_all(disk_text("\n\n").as_bytes());
            let _ = file.writer.flush();
        }
        let _ = state.console.flush();
    }

    /// Calls [`Logger::finish`] when the returned guard is dropped.
    pub fn finish_on_drop(&self) -> FinishOnDrop<'_> {
        FinishOnDrop(self)
    }
}

/// Finishes the log when it goes out of scope, also on an early return.
pub struct FinishOnDrop<'a>(&'a Logger);

impl Drop for FinishOnDrop<'_> {
    fn drop(&mut self) {
        self.0.finish();
    }
}

impl Log for Logger {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        let state = self.lock();
        entry_level(metadata.level()) >= state.console_level.min(state.file_level)
    }

    fn log(&self, record: &Record<'_>) {
        if self.enabled(record.metadata()) {
            self.write(entry_level(record.level()), record.target(), &record.args().to_string());
        }
    }

    fn flush(&self) {
        if let Some(file) = self.lock().file.as_mut() {
            let _ = file.writer.flush();
        }
    }
}

static GLOBAL: OnceLock<Logger> = OnceLock::new();

/// Makes the process-wide logger the `log` crate's backend and returns it.
/// Safe to call again: it returns the same logger.
pub fn install() -> &'static Logger {
    let logger = GLOBAL.get_or_init(Logger::new);
    // Fails only when another backend was set first; this one then still
    // serves direct `write` calls.
    if log::set_logger(logger).is_ok() {
        log::set_max_level(logger.lock().max_filter());
    }
    logger
}

/// Writes a critical entry on the installed logger, for failures that end
/// the process. The `log` crate has no critical level; see the module docs.
pub fn critical(module: &str, message: &str) {
    install().write(LogLevel::Critical, module, message);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn given_a_local_time_when_formatted_then_it_has_the_cpp_layout() {
        // GIVEN a time three hours and thirty minutes west of UTC
        let time = LocalTime {
            year: 2026,
            month: 1,
            day: 2,
            hour: 3,
            minute: 4,
            second: 5,
            millisecond: 6,
            utc_offset_minutes: -210,
        };
        // WHEN formatted
        // THEN every field is zero padded and the offset is signed hhmm
        assert_eq!(time.format(), "2026-01-02 03:04:05.006 -0330");
        assert_eq!(
            LocalTime {
                utc_offset_minutes: 0,
                ..time
            }
            .format(),
            "2026-01-02 03:04:05.006 +0000"
        );
    }

    #[test]
    fn given_unix_seconds_when_converted_then_the_utc_civil_time_comes_back() {
        // GIVEN a leap day and the epoch
        // WHEN converted
        // THEN the fields match
        assert_eq!(LocalTime::from_unix_utc(0, 0).format(), "1970-01-01 00:00:00.000 +0000");
        assert_eq!(
            LocalTime::from_unix_utc(1_709_210_096, 7).format(),
            "2024-02-29 12:34:56.007 +0000"
        );
    }

    #[test]
    fn given_a_config_path_when_the_log_path_is_derived_then_it_sits_beside_the_config() {
        // GIVEN a config path with a directory and one without
        // WHEN the log path is derived
        // THEN the first uses its directory and the second the current directory
        let chosen = log_path(
            Some("logs"),
            Path::new("conf/TheWatcherAgent.conf"),
            "TheWatcherAgent.log",
        );
        assert_eq!(chosen, Path::new("logs").join("TheWatcherAgent.log"));
        let not_chosen = log_path(None, Path::new("conf/TheWatcherAgent.conf"), "TheWatcherAgent.log");
        assert_eq!(not_chosen, Path::new("conf").join("TheWatcherAgent.log"));
        let beside = log_path_for_config(Path::new("conf/TheWatcherAgent.conf"), "TheWatcherAgent.log");
        assert_eq!(beside, Path::new("conf").join("TheWatcherAgent.log"));
        let bare = log_path_for_config(Path::new("TheWatcherAgent.conf"), "TheWatcherAgent.log");
        assert_eq!(bare, std::env::current_dir().expect("cwd").join("TheWatcherAgent.log"));
    }

    #[test]
    fn given_the_eight_levels_when_mapped_then_each_has_a_log_filter() {
        // GIVEN every level
        // WHEN mapped to a `log` filter
        // THEN notice shares warning's and critical shares error's
        assert_eq!(level_filter(LogLevel::Trace), LevelFilter::Trace);
        assert_eq!(level_filter(LogLevel::Notice), LevelFilter::Warn);
        assert_eq!(level_filter(LogLevel::Warning), LevelFilter::Warn);
        assert_eq!(level_filter(LogLevel::Critical), LevelFilter::Error);
        assert_eq!(level_filter(LogLevel::Off), LevelFilter::Off);
    }
}
