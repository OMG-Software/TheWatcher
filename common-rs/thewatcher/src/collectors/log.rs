//! Log monitoring with regex matches sent as `LOG_MATCH` frames: log file
//! tailing (port of `agent/collectors/log_collector.*`), the systemd journal on
//! Linux ([`journal`]) and Windows Event Log channels ([`eventlog`]).
//!
//! SEC-10: each source reads only what an agent-local allowlist names, which
//! the server cannot change: files under `LOG_ALLOWED_DIRS`, journal units in
//! `LOG_ALLOWED_JOURNAL_UNITS` and Event Log channels in
//! `LOG_ALLOWED_EVENT_CHANNELS`. A source whose allowlist is empty is not read
//! at all (fail closed).
//!
//! The collection thread owns the collector (issue #87), so there is no
//! locking here: every method takes `&mut self`.

use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::io;
use std::path::{Component, Path, PathBuf};

use regex::bytes::{Regex, RegexBuilder};

use super::Collector;
use crate::collector_config::{LogMonitorConfig, LogSource};
use crate::log_pattern::check_log_pattern;
use crate::log_target::{check_log_target, journal_unit_name, same_event_channel};
use crate::metrics::SystemMetrics;
use crate::proto::LogMatch;

#[cfg(windows)]
mod eventlog;
#[cfg(target_os = "linux")]
mod journal;

// SEC-10 hard bounds. The server supplies path + pattern; without these caps a
// hostile or careless configuration could make the agent read arbitrary
// amounts of data inside its collection thread.
const MAX_PATTERN_LEN: usize = 256;
const MAX_LINE_LEN: usize = 64 * 1024;
const MAX_MATCHES_PER_TICK: usize = 100;
const MAX_BYTES_PER_TICK: u64 = 1024 * 1024;
const READ_CHUNK_SIZE: usize = 64 * 1024;
/// Journal or Event Log entries one watch reads per tick, at most.
const MAX_ENTRIES_PER_TICK: usize = 1000;

// ── Paths ────────────────────────────────────────────────────────────────────

/// Removes the `\\?\` (or `\\?\UNC\`) prefix `std::fs::canonicalize` and
/// `GetFinalPathNameByHandleW` add, so every path the collector compares has
/// the one ordinary form (`C:\dir`, `\\server\share`). Other verbatim paths
/// (`\\?\Volume{...}`) are left alone: they never match an ordinary entry.
#[cfg(windows)]
fn strip_verbatim_prefix(wide: &[u16]) -> Vec<u16> {
    let utf16 = |text: &str| text.encode_utf16().collect::<Vec<u16>>();
    if let Some(rest) = wide.strip_prefix(utf16(r"\\?\UNC\").as_slice()) {
        return [utf16(r"\\").as_slice(), rest].concat();
    }
    if let Some(rest) = wide.strip_prefix(utf16(r"\\?\").as_slice()) {
        // Only a drive path (`C:` followed by `\` or the end) has an ordinary form.
        let is_drive = matches!(rest, [letter, colon, ..] if *colon == u16::from(b':') && char::from_u32(u32::from(*letter)).is_some_and(|c| c.is_ascii_alphabetic()))
            && rest.get(2).is_none_or(|sep| *sep == u16::from(b'\\'));
        if is_drive {
            return rest.to_vec();
        }
    }
    wide.to_vec()
}

#[cfg(windows)]
fn simplify(path: PathBuf) -> PathBuf {
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    let wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    PathBuf::from(OsString::from_wide(&strip_verbatim_prefix(&wide)))
}

#[cfg(not(windows))]
fn simplify(path: PathBuf) -> PathBuf {
    path
}

/// Like C++ `std::filesystem::weakly_canonical`: symlinks and `..` in the
/// part of the path that exists are resolved, the rest is appended unchanged.
/// A `..` in the part that does not exist is an error (fail closed): it
/// cannot be resolved on disk, and appended unresolved it would leave an
/// allowlisted prefix on a path that climbs out. On Windows,
/// `std::path::absolute` has already resolved every `..` by name, as Windows
/// itself does when opening a path, so none is left to find there.
fn weakly_canonical(path: &Path) -> io::Result<PathBuf> {
    let mut existing = std::path::absolute(path)?;
    let mut missing: Vec<OsString> = Vec::new();
    loop {
        match std::fs::canonicalize(&existing) {
            Ok(resolved) => {
                let mut out = simplify(resolved);
                out.extend(missing.iter().rev());
                return Ok(out);
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                if existing.components().next_back() == Some(Component::ParentDir) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("'..' follows a directory that does not exist in {}", path.display()),
                    ));
                }
                let (Some(name), Some(parent)) = (existing.file_name(), existing.parent()) else {
                    return Err(error);
                };
                missing.push(name.to_owned());
                existing = parent.to_path_buf();
            }
            Err(error) => return Err(error),
        }
    }
}

/// Path components compare case-insensitively on Windows (NTFS), where the
/// path the OS reports may differ in case from the allowlist entry.
#[cfg(windows)]
fn same_component(a: &OsStr, b: &OsStr) -> bool {
    use std::os::windows::ffi::OsStrExt;
    let fold = |unit: u16| match char::from_u32(u32::from(unit)) {
        Some(c) => c.to_lowercase().next().map_or(u32::from(unit), u32::from),
        None => u32::from(unit), // an unpaired surrogate has no case
    };
    let (mut a, mut b) = (a.encode_wide(), b.encode_wide());
    loop {
        match (a.next(), b.next()) {
            (None, None) => return true,
            (Some(x), Some(y)) if fold(x) == fold(y) => {}
            _ => return false,
        }
    }
}

#[cfg(not(windows))]
fn same_component(a: &OsStr, b: &OsStr) -> bool {
    a == b
}

/// True when `path` (already resolved) lies under one of `dirs`, comparing
/// whole path components so `/allowed2` does not count as under `/allowed`.
/// An empty directory never matches (it would otherwise match everything).
pub fn is_path_allowed(path: &Path, dirs: &[PathBuf]) -> bool {
    dirs.iter().any(|dir| {
        let mut path_components = path.components();
        let mut dir_components = dir.components().peekable();
        dir_components.peek().is_some()
            && dir_components.all(|d| {
                path_components
                    .next()
                    .is_some_and(|p| same_component(p.as_os_str(), d.as_os_str()))
            })
    })
}

// ── The opened file ──────────────────────────────────────────────────────────

/// A file opened exactly once. Every later check (type, identity, size,
/// location) and read goes through this one descriptor/handle, so the
/// pathname cannot be swapped for a symlink or FIFO between the checks and
/// the reads (SEC-10 TOCTOU).
struct OpenedFile {
    file: std::fs::File,
    /// File identity: inode on Linux, NTFS file index on Windows.
    id: u64,
    size: u64,
    /// Where the OS says the opened object really lives; `None` when it cannot
    /// tell (Linux without /proc), and the file is then not read.
    real_path: Option<PathBuf>,
}

enum OpenOutcome {
    Opened(OpenedFile),
    Missing,
    /// A symlink, FIFO, device or directory.
    NotRegular,
    Failed(String),
}

impl OpenedFile {
    /// Reads up to `buffer.len()` bytes at `offset`; 0 at the end of the file.
    #[cfg(unix)]
    fn read_at(&self, offset: u64, buffer: &mut [u8]) -> io::Result<usize> {
        use std::os::unix::fs::FileExt;
        loop {
            match self.file.read_at(buffer, offset) {
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                result => return result,
            }
        }
    }

    #[cfg(windows)]
    fn read_at(&self, offset: u64, buffer: &mut [u8]) -> io::Result<usize> {
        use std::os::windows::fs::FileExt;
        self.file.seek_read(buffer, offset)
    }
}

/// True when an opened file may be read: the OS reported where the opened
/// object really lives (`real_path`), and that is under an allowed directory.
/// When the OS cannot say, the file is refused (fail closed): the check before
/// the open cannot rule out a directory in the path being swapped for a
/// symlink between that check and the open, and `O_NOFOLLOW` only guards the
/// last component.
fn opened_file_is_allowed(real_path: Option<&Path>, allowed_dirs: &[PathBuf]) -> bool {
    real_path.is_some_and(|opened| is_path_allowed(opened, allowed_dirs))
}

/// Linux: opens read-only with `O_NOFOLLOW` and `O_NONBLOCK`, then requires a
/// regular file. `O_NOFOLLOW` never traverses a symlink swapped in at the last
/// component; `O_NONBLOCK` keeps the open of a FIFO from blocking the
/// collection thread (it is rejected by the type check).
#[cfg(unix)]
fn open_file(path: &Path) -> OpenOutcome {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)
    {
        Ok(file) => file,
        Err(error) => {
            return match error.raw_os_error() {
                Some(libc::ENOENT | libc::ENOTDIR) => OpenOutcome::Missing,
                // The last component is a symlink.
                Some(libc::ELOOP | libc::EMLINK) => OpenOutcome::NotRegular,
                _ => OpenOutcome::Failed(error.to_string()),
            };
        }
    };
    let metadata = match file.metadata() {
        Ok(metadata) => metadata,
        Err(error) => return OpenOutcome::Failed(error.to_string()),
    };
    if !metadata.is_file() {
        return OpenOutcome::NotRegular;
    }
    // The path the kernel says the descriptor refers to, if /proc is mounted.
    let real_path = std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd())).ok();
    OpenOutcome::Opened(OpenedFile {
        id: metadata.ino(),
        size: metadata.len(),
        real_path,
        file,
    })
}

/// Windows: opens without following reparse points, then requires a regular
/// disk file and resolves its final path. Fails closed when the final path
/// cannot be determined.
#[cfg(windows)]
fn open_file(path: &Path) -> OpenOutcome {
    use std::os::windows::ffi::OsStringExt;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;

    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_NAME_NORMALIZED, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        FILE_TYPE_DISK, GetFileInformationByHandle, GetFileType, GetFinalPathNameByHandleW, VOLUME_NAME_DOS,
    };

    const ERROR_FILE_NOT_FOUND: i32 = 2;
    const ERROR_PATH_NOT_FOUND: i32 = 3;

    // Share everything so the writer (and a rotating logger) is never blocked.
    let file = match std::fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
    {
        Ok(file) => file,
        Err(error) => {
            return match error.raw_os_error() {
                Some(ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND) => OpenOutcome::Missing,
                _ => OpenOutcome::Failed(error.to_string()),
            };
        }
    };
    let handle = file.as_raw_handle();

    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: `handle` is open for as long as `file` lives, and `info` is a live struct.
    if unsafe { GetFileInformationByHandle(handle, &mut info) } == 0 {
        return OpenOutcome::Failed(io::Error::last_os_error().to_string());
    }
    // Reparse points (symlinks, junctions) are opened as themselves, not followed;
    // refuse them along with directories and non-disk objects.
    // SAFETY: `handle` is open.
    let file_type = unsafe { GetFileType(handle) };
    if info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY) != 0
        || file_type != FILE_TYPE_DISK
    {
        return OpenOutcome::NotRegular;
    }

    // The call returns the length needed (with the NUL) when the buffer is too small.
    let mut buffer = vec![0u16; 260];
    let mut length = 0usize;
    for _ in 0..2 {
        // SAFETY: `handle` is open and `buffer` is writable for `buffer.len()` UTF-16 units.
        let written = unsafe {
            GetFinalPathNameByHandleW(
                handle,
                buffer.as_mut_ptr(),
                u32::try_from(buffer.len()).unwrap_or(u32::MAX),
                FILE_NAME_NORMALIZED | VOLUME_NAME_DOS,
            )
        } as usize;
        if written < buffer.len() {
            length = written;
            break;
        }
        buffer.resize(written + 1, 0);
    }
    if length == 0 {
        return OpenOutcome::Failed("GetFinalPathNameByHandleW failed".to_string());
    }
    let real_path = PathBuf::from(OsString::from_wide(&strip_verbatim_prefix(&buffer[..length])));

    let combine = |high: u32, low: u32| (u64::from(high) << 32) | u64::from(low);
    OpenOutcome::Opened(OpenedFile {
        id: combine(info.nFileIndexHigh, info.nFileIndexLow),
        size: combine(info.nFileSizeHigh, info.nFileSizeLow),
        real_path: Some(real_path),
        file,
    })
}

// ── Allowlist ────────────────────────────────────────────────────────────────

/// Parses a `LOG_ALLOWED_DIRS` value (`;` separated on Windows, `:` elsewhere)
/// into resolved directories. Empty and unresolvable entries are dropped.
pub fn parse_log_allowed_dirs(value: impl AsRef<OsStr>) -> Vec<PathBuf> {
    std::env::split_paths(value.as_ref())
        .filter(|entry| !entry.as_os_str().is_empty())
        .filter_map(|entry| weakly_canonical(&entry).ok())
        .collect()
}

/// Parses `LOG_ALLOWED_DIRS` (';' separated on Windows, ':' elsewhere) into
/// resolved directories. Unresolvable entries are dropped; unset gives an
/// empty list.
pub fn parse_log_allowed_dirs_from_env() -> Vec<PathBuf> {
    std::env::var_os("LOG_ALLOWED_DIRS")
        .map(parse_log_allowed_dirs)
        .unwrap_or_default()
}

/// Parses a `LOG_ALLOWED_JOURNAL_UNITS` or `LOG_ALLOWED_EVENT_CHANNELS` value:
/// names separated by commas on every platform (a unit name may contain `:`
/// and a channel name spaces and `/`, but neither a comma). White space
/// around a name is dropped, and so are empty entries.
pub fn parse_log_allowed_names(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(str::to_string)
        .collect()
}

/// The agent-local allowlists (SEC-10), one per log source. The server cannot
/// change them; an empty list keeps its source switched off.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct LogAllowlist {
    /// Directories whose files may be tailed (`LOG_ALLOWED_DIRS`).
    pub dirs: Vec<PathBuf>,
    /// Journal units that may be read (`LOG_ALLOWED_JOURNAL_UNITS`, Linux).
    pub journal_units: Vec<String>,
    /// Event Log channels that may be read (`LOG_ALLOWED_EVENT_CHANNELS`, Windows).
    pub event_channels: Vec<String>,
}

impl LogAllowlist {
    /// Reads the three allowlists from the agent's environment. An unset
    /// variable, or one that is not valid Unicode, gives an empty list.
    pub fn from_env() -> Self {
        let names = |variable: &str| {
            std::env::var(variable)
                .map(|value| parse_log_allowed_names(&value))
                .unwrap_or_default()
        };
        Self {
            dirs: parse_log_allowed_dirs_from_env(),
            journal_units: names("LOG_ALLOWED_JOURNAL_UNITS"),
            event_channels: names("LOG_ALLOWED_EVENT_CHANNELS"),
        }
    }
}

// ── Tailing ──────────────────────────────────────────────────────────────────

/// Identifies one watch (location + indicator + pattern). The same file, unit
/// or channel may feed several indicators, and each keeps its own read
/// position.
type WatchKey = (String, String, String);

/// What a watch reads, as its matches name it: the file's path,
/// `journal:<unit>` or `eventlog:<channel>`.
fn location(config: &LogMonitorConfig) -> String {
    match config.log_source() {
        Some(LogSource::File) => config.path.clone(),
        Some(LogSource::Journal) => format!("journal:{}", journal_unit_name(&config.target)),
        Some(LogSource::EventLog) => format!("eventlog:{}", config.target),
        None => format!("{}:{}", config.source, config.target),
    }
}

fn watch_key(config: &LogMonitorConfig) -> WatchKey {
    (location(config), config.indicator_name.clone(), config.pattern.clone())
}

#[derive(Debug)]
struct FileState {
    /// True until the watch has met its file.
    fresh: bool,
    /// File identity; `None` with `fresh == false`: the file was missing when last polled.
    id: Option<u64>,
    /// Start of the first byte not yet fully processed.
    offset: u64,
    /// True while the rest of an over-long line is being dropped: the truncated
    /// prefix was already evaluated, so only skip to the next '\n'.
    discarding: bool,
}

impl FileState {
    fn fresh() -> Self {
        Self {
            fresh: true,
            id: None,
            offset: 0,
            discarding: false,
        }
    }

    fn missing() -> Self {
        Self {
            fresh: false,
            ..Self::fresh()
        }
    }
}

/// Where a watch that meets an existing file for the first time starts
/// reading, and whether it is inside an over-long line (so the rest of that
/// line is dropped). This is the end of the file, moved back to the start of
/// an unterminated last line so that line is matched whole once it ends.
fn initial_position(file: &OpenedFile) -> (u64, bool) {
    let size = file.size;
    if size == 0 {
        return (0, false);
    }
    let tail_len = size.min(MAX_LINE_LEN as u64) as usize;
    let mut tail = vec![0u8; tail_len];
    let tail_start = size - tail_len as u64;
    match file.read_at(tail_start, &mut tail) {
        Ok(read) if read == tail_len => {}
        _ => return (size, false), // cannot look: start at the end
    }
    if let Some(newline) = tail.iter().rposition(|&b| b == b'\n') {
        return (tail_start + newline as u64 + 1, false);
    }
    // No newline in the last MAX_LINE_LEN bytes. A short file is one
    // unterminated line; otherwise this is the middle of an over-long line.
    if tail_len as u64 == size {
        (0, false)
    } else {
        (size, true)
    }
}

/// Queues a match when `line` matches; `location` names what was read (see
/// [`location`]). Returns whether it matched.
fn emit_if_match(
    line: &[u8],
    regex: &Regex,
    config: &LogMonitorConfig,
    location: &str,
    pending: &mut Vec<LogMatch>,
) -> bool {
    if line.is_empty() || !regex.is_match(line) {
        return false;
    }
    // The wire carries text, so bytes that are not UTF-8 are replaced.
    let matched_line = String::from_utf8_lossy(line).into_owned();
    log::debug!(
        "LogCollector match indicator={} path={location} line={}",
        config.indicator_name,
        matched_line.chars().take(80).collect::<String>()
    );
    pending.push(LogMatch {
        indicator_name: config.indicator_name.clone(),
        path: location.to_string(),
        matched_line,
        severity: config.severity.clone(),
    });
    true
}

/// Compiles a log-monitor pattern: byte-oriented, with ASCII-only classes,
/// like the C++ `std::regex` on narrow characters, so "." matches any byte
/// and non-UTF-8 lines still match.
fn compile_pattern(pattern: &str) -> Result<Regex, regex::Error> {
    RegexBuilder::new(pattern).unicode(false).build()
}

/// SEC-10: bounded reading with hard caps on bytes and matches per tick.
/// Semantics:
///  - Only lines terminated by '\n' are matched. A trailing unterminated line
///    (a writer mid-write) and a line cut by the per-tick byte cap are not
///    consumed: the offset goes back to the line start and the line is read
///    again, whole, on a later tick, so it is matched exactly once. A file
///    that stays unterminated forever just re-reads that one (< MAX_LINE_LEN)
///    line each tick and matches nothing.
///  - A line longer than MAX_LINE_LEN is evaluated once, truncated, as soon as
///    it overflows; the remainder is dropped up to the next '\n'
///    (`state.discarding` carries this across ticks).
fn read_new_lines(
    file: &OpenedFile,
    state: &mut FileState,
    regex: &Regex,
    config: &LogMonitorConfig,
    pending: &mut Vec<LogMatch>,
) {
    let first_new_match = pending.len();
    let mut pos = state.offset; // next byte to read
    let mut line_start = pos; // where the current line began
    let mut discarding = state.discarding; // inside the tail of an over-long line
    let mut bytes_read = 0u64;
    let mut line: Vec<u8> = Vec::new();
    let mut chunk = vec![0u8; READ_CHUNK_SIZE];

    while bytes_read < MAX_BYTES_PER_TICK && pending.len() - first_new_match < MAX_MATCHES_PER_TICK {
        let want = READ_CHUNK_SIZE.min(usize::try_from(MAX_BYTES_PER_TICK - bytes_read).unwrap_or(READ_CHUNK_SIZE));
        let read = match file.read_at(pos, &mut chunk[..want]) {
            Ok(0) => break, // end of the file
            Ok(read) => read,
            Err(error) => {
                log::warn!("LogCollector read path={} error={error}", config.path);
                break;
            }
        };
        for &byte in &chunk[..read] {
            if pending.len() - first_new_match >= MAX_MATCHES_PER_TICK {
                break; // the rest of the chunk is read again next tick
            }
            pos += 1;
            bytes_read += 1;
            if byte == b'\n' {
                // CRLF logs: the carriage return belongs to the line ending, not the line.
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                if !discarding {
                    emit_if_match(&line, regex, config, &config.path, pending);
                }
                line.clear();
                discarding = false;
                line_start = pos;
            } else if discarding {
                // Dropping the rest of an over-long line.
            } else if line.len() < MAX_LINE_LEN {
                line.push(byte);
            } else {
                emit_if_match(&line, regex, config, &config.path, pending);
                line.clear();
                discarding = true;
            }
        }
    }

    state.discarding = discarding;
    // Mid-line (not discarding): rewind to the line start so it is processed whole.
    state.offset = if !discarding && pos != line_start {
        line_start
    } else {
        pos
    };
}

/// Reads new complete lines from one file for one watch and queues pattern
/// matches. Forgets the watch's state and returns when the path does not
/// resolve, is outside the allowlist or is not a regular file; a missing file
/// is remembered so that it is read from its first byte once it appears. A
/// watch seen for the first time starts at the end of an existing file (history
/// is not replayed). Reads are capped per tick. An invalid regex is logged and
/// the file is skipped.
fn tail_file(
    allowed_dirs: &[PathBuf],
    states: &mut HashMap<WatchKey, FileState>,
    pending: &mut Vec<LogMatch>,
    config: &LogMonitorConfig,
) {
    let key = watch_key(config);
    // SEC-10: resolve symlinks and require the real location to sit inside a
    // locally allowlisted directory. The server cannot extend this list.
    let Ok(resolved) = weakly_canonical(Path::new(&config.path)) else {
        states.remove(&key);
        return;
    };
    if !is_path_allowed(&resolved, allowed_dirs) {
        log::warn!("LogCollector path outside LOG_ALLOWED_DIRS path={}", config.path);
        states.remove(&key);
        return;
    }

    // SEC-10: open the file once; the type check, identity, size and every read
    // below use this one descriptor, so swapping the pathname for a symlink or
    // FIFO after the check above gains an attacker nothing.
    let file = match open_file(&resolved) {
        OpenOutcome::Opened(file) => file,
        OpenOutcome::Missing => {
            // Not there yet: remember that, so the file is read from its first byte
            // when it appears (it is new content, not history).
            states.insert(key, FileState::missing());
            return;
        }
        OpenOutcome::NotRegular => {
            // Directories, devices, fifos and symlinks are rejected outright.
            log::warn!("LogCollector path is not a regular file path={}", config.path);
            states.remove(&key);
            return;
        }
        OpenOutcome::Failed(error) => {
            log::warn!("LogCollector open path={} error={error}", config.path);
            states.remove(&key);
            return;
        }
    };

    // Re-check containment on the object we actually opened.
    if !opened_file_is_allowed(file.real_path.as_deref(), allowed_dirs) {
        if file.real_path.is_none() {
            log::warn!(
                "LogCollector cannot tell where the opened file lives (is /proc mounted?); not reading path={}",
                config.path
            );
        } else {
            log::warn!("LogCollector opened file outside LOG_ALLOWED_DIRS path={}", config.path);
        }
        states.remove(&key);
        return;
    }

    let state = states.entry(key).or_insert_with(FileState::fresh);
    if state.fresh {
        // First sight of an already existing file: start where the writer is now so
        // enabling a monitor does not replay history as new alerts. An unterminated
        // last line is the writer's current line, so begin at its start and match it
        // once it completes.
        state.fresh = false;
        state.id = Some(file.id);
        (state.offset, state.discarding) = initial_position(&file);
    } else if state.id.is_none() {
        // The file did not exist when last polled; it was created after monitoring
        // began, so everything in it is new.
        *state = FileState {
            fresh: false,
            id: Some(file.id),
            offset: 0,
            discarding: false,
        };
    } else if state.id != Some(file.id) || file.size < state.offset {
        // Rotation: the file was replaced (new identity) or truncated.
        log::debug!("LogCollector rotation detected path={}", config.path);
        *state = FileState {
            fresh: false,
            id: Some(file.id),
            offset: 0,
            discarding: false,
        };
    }

    if state.offset >= file.size {
        return; // nothing new
    }

    let regex = match compile_pattern(&config.pattern) {
        Ok(regex) => regex,
        Err(error) => {
            log::warn!("LogCollector invalid regex pattern={} error={error}", config.pattern);
            return;
        }
    };
    read_new_lines(&file, state, &regex, config, pending);
}

// ── Journal and Event Log entries ────────────────────────────────────────────

/// What one journal or Event Log watch has read in this tick, against the
/// per-tick caps. An entry yields at most one match, so a source that takes no
/// more entries than [`EntryBudget::entries_left`] never takes one it cannot
/// process: the rest wait in the journal or subscription for the next tick.
struct EntryBudget {
    entries: usize,
    bytes: u64,
    matches: usize,
}

impl EntryBudget {
    fn new() -> Self {
        Self {
            entries: 0,
            bytes: 0,
            matches: 0,
        }
    }

    /// Entries the watch may still take in this tick.
    fn entries_left(&self) -> usize {
        if self.bytes >= MAX_BYTES_PER_TICK {
            return 0;
        }
        (MAX_ENTRIES_PER_TICK - self.entries).min(MAX_MATCHES_PER_TICK - self.matches)
    }

    /// Counts one entry of `line_len` bytes, which matched or not.
    fn record(&mut self, line_len: usize, matched: bool) {
        self.entries += 1;
        self.bytes += line_len as u64;
        if matched {
            self.matches += 1;
        }
    }
}

/// A journal or Event Log entry as the line its pattern is matched against.
/// A run of white space holding a line break becomes one space, so a
/// multi-line message (most Security events, for one) reads as one line with
/// its other spacing kept; trailing white space is dropped; and the text is cut
/// to `MAX_LINE_LEN` bytes at a character boundary.
fn entry_line(text: &str) -> String {
    let mut line = String::with_capacity(text.len().min(MAX_LINE_LEN));
    let mut chars = text.trim_end().chars().peekable();
    while let Some(c) = chars.next() {
        if line.len() > MAX_LINE_LEN {
            break;
        }
        if !c.is_whitespace() {
            line.push(c);
            continue;
        }
        let run_start = line.len();
        let mut has_break = false;
        let mut next = Some(c);
        // The whole run is read, so a run past the limit still folds; only
        // what can fit is kept.
        while let Some(space) = next {
            has_break |= matches!(space, '\n' | '\r');
            if line.len() <= MAX_LINE_LEN {
                line.push(space);
            }
            next = chars.next_if(|c| c.is_whitespace());
        }
        if has_break {
            line.truncate(run_start);
            line.push(' ');
        }
    }
    if line.len() > MAX_LINE_LEN {
        let mut end = MAX_LINE_LEN;
        while !line.is_char_boundary(end) {
            end -= 1;
        }
        line.truncate(end);
    }
    line
}

/// The watch under `key`, made with a newly compiled pattern when there is
/// none yet; `None` (with a warning) when the pattern does not compile.
fn entry_watch<'a, W>(
    watches: &'a mut HashMap<WatchKey, W>,
    key: WatchKey,
    config: &LogMonitorConfig,
    make: impl FnOnce(Regex) -> W,
) -> Option<&'a mut W> {
    use std::collections::hash_map::Entry;
    match watches.entry(key) {
        Entry::Occupied(entry) => Some(entry.into_mut()),
        Entry::Vacant(entry) => match compile_pattern(&config.pattern) {
            Ok(regex) => Some(entry.insert(make(regex))),
            Err(error) => {
                log::warn!("LogCollector invalid regex pattern={} error={error}", config.pattern);
                None
            }
        },
    }
}

/// Whether this platform has the log `source` reads.
fn source_supported(source: LogSource) -> bool {
    match source {
        LogSource::File => true,
        LogSource::Journal => cfg!(target_os = "linux"),
        LogSource::EventLog => cfg!(windows),
    }
}

/// Tails the configured files, journal units and Event Log channels and
/// queues regex matches for the agent to send.
#[derive(Debug, Default)]
pub struct LogCollector {
    configs: Vec<LogMonitorConfig>,
    allowed_dirs: Vec<PathBuf>,
    /// Full unit names (`nginx.service`).
    allowed_journal_units: Vec<String>,
    allowed_event_channels: Vec<String>,
    /// One entry per file watch (path + indicator + pattern), not per path.
    states: HashMap<WatchKey, FileState>,
    /// One entry per journal watch, holding its open journal.
    #[cfg(target_os = "linux")]
    journals: HashMap<WatchKey, journal::JournalWatch>,
    /// One entry per Event Log watch, holding its subscription.
    #[cfg(windows)]
    event_logs: HashMap<WatchKey, eventlog::EventLogWatch>,
    pending: Vec<LogMatch>,
}

impl LogCollector {
    pub fn new() -> Self {
        Self::default()
    }

    /// Replaces the monitors; the read state of dropped watches is discarded
    /// (and their journals and subscriptions closed).
    pub fn set_configs(&mut self, configs: Vec<LogMonitorConfig>) {
        self.configs = configs;
        let keys: std::collections::HashSet<WatchKey> = self.configs.iter().map(watch_key).collect();
        self.states.retain(|key, _| keys.contains(key));
        #[cfg(target_os = "linux")]
        self.journals.retain(|key, _| keys.contains(key));
        #[cfg(windows)]
        self.event_logs.retain(|key, _| keys.contains(key));
    }

    /// Sets all three SEC-10 allowlists.
    pub fn set_allowlist(&mut self, allowlist: LogAllowlist) {
        self.set_allowed_dirs(allowlist.dirs);
        self.set_allowed_journal_units(allowlist.journal_units);
        self.set_allowed_event_channels(allowlist.event_channels);
    }

    /// SEC-10 allowlist of journal units. A name without a unit type is a
    /// service (`nginx` is `nginx.service`), as for `journalctl -u`; names
    /// systemd would refuse are dropped.
    pub fn set_allowed_journal_units(&mut self, units: Vec<String>) {
        self.allowed_journal_units.clear();
        for unit in units {
            match check_log_target(LogSource::Journal, &unit) {
                None => self.allowed_journal_units.push(journal_unit_name(&unit)),
                Some(reason) => log::warn!("LogCollector ignoring journal allowlist entry unit={unit} reason={reason}"),
            }
        }
        log::debug!(
            "LogCollector journal allowlist updated entry_count={}",
            self.allowed_journal_units.len()
        );
    }

    /// SEC-10 allowlist of Event Log channels, compared without regard to
    /// case; names no channel could have are dropped.
    pub fn set_allowed_event_channels(&mut self, channels: Vec<String>) {
        self.allowed_event_channels.clear();
        for channel in channels {
            match check_log_target(LogSource::EventLog, &channel) {
                None => self.allowed_event_channels.push(channel),
                Some(reason) => {
                    log::warn!("LogCollector ignoring Event Log allowlist entry channel={channel} reason={reason}");
                }
            }
        }
        log::debug!(
            "LogCollector Event Log allowlist updated entry_count={}",
            self.allowed_event_channels.len()
        );
    }

    /// SEC-10 allowlist. Entries are canonicalized; unresolvable ones are dropped.
    ///
    /// `tail_file` compares fully resolved file paths against this list, so the
    /// entries are resolved the same way (Windows 8.3 and `\\?\` forms,
    /// symlinked or "a/../b" directories). Unresolvable or empty entries are
    /// dropped: an empty entry would otherwise allow everything.
    pub fn set_allowed_dirs(&mut self, dirs: Vec<PathBuf>) {
        self.allowed_dirs.clear();
        for dir in dirs {
            let resolved = if dir.as_os_str().is_empty() {
                None
            } else {
                weakly_canonical(&dir).ok()
            };
            match resolved {
                Some(resolved) => self.allowed_dirs.push(resolved),
                None => log::warn!(
                    "LogCollector ignoring unresolvable allowlist entry path={}",
                    dir.display()
                ),
            }
        }
        log::debug!("LogCollector allowlist updated entry_count={}", self.allowed_dirs.len());
    }

    /// Reads what is new in every configured file, journal unit and Event Log
    /// channel and queues matches. A source whose allowlist is empty is not
    /// read (fail closed), nor one this platform does not have. Skips disabled
    /// or incomplete configs, unknown sources and over-long or refused
    /// patterns. An error on one monitor is logged and does not stop the others.
    pub fn tick(&mut self) {
        let configs = std::mem::take(&mut self.configs);
        let runnable = self.runnable_sources(&configs);
        for config in &configs {
            if !config.enabled || config.pattern.is_empty() || config.indicator_name.is_empty() {
                continue;
            }
            let Some(source) = config.log_source() else {
                log::warn!(
                    "LogCollector skipping a monitor whose source this agent does not know source={} indicator={}",
                    config.source,
                    config.indicator_name
                );
                continue;
            };
            // A file monitor without a path is incomplete. (Agents that predate
            // sources skip journal and Event Log monitors the same way.)
            if (source == LogSource::File && config.path.is_empty()) || !runnable.contains(&source) {
                continue;
            }
            let location = location(config);
            if config.pattern.len() > MAX_PATTERN_LEN {
                log::warn!(
                    "LogCollector pattern too long path={location} pattern_len={}",
                    config.pattern.len()
                );
                continue;
            }
            if let Some(reason) = check_log_pattern(&config.pattern) {
                log::warn!("LogCollector pattern refused path={location} reason={reason}");
                continue;
            }
            match source {
                LogSource::File => tail_file(&self.allowed_dirs, &mut self.states, &mut self.pending, config),
                LogSource::Journal | LogSource::EventLog => self.poll_entries(source, config, location),
            }
        }
        self.configs = configs;
    }

    /// The sources this tick reads: those an enabled monitor uses, that this
    /// platform has, and whose allowlist is not empty. Each source left out
    /// for its platform or allowlist is logged once per tick.
    fn runnable_sources(&self, configs: &[LogMonitorConfig]) -> Vec<LogSource> {
        LogSource::ALL
            .into_iter()
            .filter(|&source| {
                if !configs.iter().any(|c| c.enabled && c.log_source() == Some(source)) {
                    return false;
                }
                if !source_supported(source) {
                    log::warn!(
                        "LogCollector {} monitors are not read on this platform; skipping them",
                        source.as_str()
                    );
                    return false;
                }
                // SEC-10: with no allowlist a source is disabled outright. The
                // monitored contents land on the dashboard, so an empty
                // allowlist must not fall back to "read anything".
                let (empty, what, variable) = match source {
                    LogSource::File => (self.allowed_dirs.is_empty(), "files", "LOG_ALLOWED_DIRS"),
                    LogSource::Journal => (
                        self.allowed_journal_units.is_empty(),
                        "the journal",
                        "LOG_ALLOWED_JOURNAL_UNITS",
                    ),
                    LogSource::EventLog => (
                        self.allowed_event_channels.is_empty(),
                        "the Event Log",
                        "LOG_ALLOWED_EVENT_CHANNELS",
                    ),
                };
                if empty {
                    log::warn!("Log monitoring of {what} disabled: {variable} is not configured");
                }
                !empty
            })
            .collect()
    }

    /// Reads one journal or Event Log monitor, once its target is valid and
    /// allowlisted. A monitor that is refused loses its watch.
    fn poll_entries(&mut self, source: LogSource, config: &LogMonitorConfig, location: String) {
        let key = (location.clone(), config.indicator_name.clone(), config.pattern.clone());
        if let Some(reason) = check_log_target(source, &config.target) {
            log::warn!("LogCollector target refused path={location} reason={reason}");
            self.forget(&key);
            return;
        }
        if !self.allowlisted(source, &config.target) {
            let variable = match source {
                LogSource::Journal => "LOG_ALLOWED_JOURNAL_UNITS",
                LogSource::EventLog => "LOG_ALLOWED_EVENT_CHANNELS",
                LogSource::File => "LOG_ALLOWED_DIRS",
            };
            log::warn!("LogCollector path={location} is not in {variable}");
            self.forget(&key);
            return;
        }
        match source {
            #[cfg(target_os = "linux")]
            LogSource::Journal => {
                let unit = journal_unit_name(&config.target);
                if let Some(watch) = entry_watch(&mut self.journals, key, config, |regex| {
                    journal::JournalWatch::new(unit, regex)
                }) {
                    watch.poll(config, &location, &mut self.pending);
                }
            }
            #[cfg(windows)]
            LogSource::EventLog => {
                let channel = config.target.clone();
                if let Some(watch) = entry_watch(&mut self.event_logs, key, config, |regex| {
                    eventlog::EventLogWatch::new(channel, regex)
                }) {
                    watch.poll(config, &location, &mut self.pending);
                }
            }
            // Not reached: `runnable_sources` leaves out what this platform lacks.
            _ => {}
        }
    }

    /// True when the journal unit or Event Log channel `target` is in its
    /// allowlist. Units compare completed (`sshd` is `sshd.service`, on both
    /// sides) and channels without regard to case. Files have their own check.
    fn allowlisted(&self, source: LogSource, target: &str) -> bool {
        match source {
            LogSource::Journal => self.allowed_journal_units.contains(&journal_unit_name(target)),
            LogSource::EventLog => self
                .allowed_event_channels
                .iter()
                .any(|channel| same_event_channel(channel, target)),
            LogSource::File => false,
        }
    }

    /// Drops the journal or Event Log watch under `key`, closing what it holds.
    fn forget(&mut self, key: &WatchKey) {
        #[cfg(target_os = "linux")]
        self.journals.remove(key);
        #[cfg(windows)]
        self.event_logs.remove(key);
    }

    /// Returns and clears the matches queued since the last call.
    pub fn take_matches(&mut self) -> Vec<LogMatch> {
        std::mem::take(&mut self.pending)
    }
}

impl Collector for LogCollector {
    fn name(&self) -> &'static str {
        "log"
    }

    /// Does nothing: the agent calls `tick` and `take_matches` after each
    /// collection pass and sends the matches as their own frames.
    fn update(&mut self, _metrics: &mut SystemMetrics) -> anyhow::Result<()> {
        Ok(())
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::strip_verbatim_prefix;

    fn stripped(path: &str) -> String {
        let wide: Vec<u16> = path.encode_utf16().collect();
        String::from_utf16(&strip_verbatim_prefix(&wide)).expect("valid UTF-16")
    }

    #[test]
    fn given_verbatim_prefixes_when_stripped_then_drive_and_unc_paths_become_ordinary() {
        // GIVEN paths as std::fs::canonicalize and GetFinalPathNameByHandleW return them
        // WHEN the verbatim prefix is stripped
        // THEN drive and UNC paths take their ordinary form and anything else is untouched
        assert_eq!(stripped(r"\\?\C:\logs\app.log"), r"C:\logs\app.log");
        assert_eq!(stripped(r"\\?\C:"), "C:");
        assert_eq!(stripped(r"\\?\UNC\server\share\app.log"), r"\\server\share\app.log");
        assert_eq!(stripped(r"C:\logs"), r"C:\logs");
        assert_eq!(stripped(r"\\?\Volume{1234}\logs"), r"\\?\Volume{1234}\logs");
        assert_eq!(stripped(r"\\?\CD:\x"), r"\\?\CD:\x");
    }
}

#[cfg(test)]
mod weakly_canonical_tests {
    use tempfile::TempDir;

    use super::*;

    fn has_parent_dir(path: &Path) -> bool {
        path.components().any(|component| component == Component::ParentDir)
    }

    #[test]
    fn given_a_missing_suffix_without_dot_dot_when_made_weakly_canonical_then_it_follows_the_resolved_part() {
        // GIVEN a path whose last two components do not exist
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("missing").join("app.log");

        // WHEN it is made weakly canonical
        let resolved = weakly_canonical(&path).expect("a missing suffix resolves");

        // THEN the suffix follows the resolved directory unchanged
        let base = weakly_canonical(dir.path()).expect("the directory resolves");
        assert_eq!(resolved, base.join("missing").join("app.log"));
        assert!(!has_parent_dir(&resolved), "{}", resolved.display());
    }

    #[cfg(not(windows))]
    #[test]
    fn given_dot_dot_after_a_directory_that_does_not_exist_when_made_weakly_canonical_then_it_is_refused() {
        // GIVEN "<dir>/missing/../../outside.log", whose ".." follow a directory
        // that does not exist, so they cannot be resolved on disk
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("missing").join("..").join("..").join("outside.log");

        // WHEN it is made weakly canonical
        let error = weakly_canonical(&path).expect_err("an unresolvable '..' must not resolve");

        // THEN it is refused as invalid, never returned with the ".." left in
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{error}");
    }

    #[cfg(not(windows))]
    #[test]
    fn given_a_path_ending_in_dot_dot_after_a_missing_directory_when_made_weakly_canonical_then_it_is_refused() {
        // GIVEN "<dir>/missing/.."
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("missing").join("..");

        // WHEN it is made weakly canonical
        let error = weakly_canonical(&path).expect_err("an unresolvable '..' must not resolve");

        // THEN it is refused as invalid
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{error}");
    }

    #[cfg(windows)]
    #[test]
    fn given_dot_dot_after_a_directory_that_does_not_exist_on_windows_when_made_weakly_canonical_then_it_is_resolved_by_name()
     {
        // GIVEN "<dir>\missing\..\..\outside.log". Windows resolves ".." by name
        // before the file system sees a path, so opening it opens
        // "<parent of dir>\outside.log" whether or not "missing" exists
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("missing").join("..").join("..").join("outside.log");

        // WHEN it is made weakly canonical
        let resolved = weakly_canonical(&path).expect("resolves by name");

        // THEN the result is that same file, with no ".." left in it
        let parent = weakly_canonical(dir.path().parent().expect("a parent")).expect("the parent resolves");
        assert_eq!(resolved, parent.join("outside.log"));
        assert!(!has_parent_dir(&resolved), "{}", resolved.display());
    }
}

#[cfg(test)]
mod opened_file_tests {
    use super::*;

    fn allowed() -> Vec<PathBuf> {
        vec![std::env::temp_dir().join("allowed")]
    }

    #[test]
    fn given_an_opened_file_the_os_cannot_locate_when_checked_then_it_is_refused() {
        // GIVEN a file opened where the OS cannot report its real path (Linux without /proc)
        // WHEN its location is checked against the allowlist
        // THEN it is refused: the check before the open cannot rule out a
        // directory swapped for a symlink between that check and the open
        assert!(!opened_file_is_allowed(None, &allowed()));
    }

    #[test]
    fn given_an_opened_file_inside_an_allowed_directory_when_checked_then_it_is_allowed() {
        // GIVEN a file whose real path is under an allowed directory
        let inside = std::env::temp_dir().join("allowed").join("app.log");

        // WHEN / THEN it may be read
        assert!(opened_file_is_allowed(Some(&inside), &allowed()));
    }

    #[test]
    fn given_an_opened_file_outside_every_allowed_directory_when_checked_then_it_is_refused() {
        // GIVEN a file whose real path is outside the allowlist (a swapped-in symlink led there)
        let outside = std::env::temp_dir().join("elsewhere").join("secret.log");

        // WHEN / THEN it is refused
        assert!(!opened_file_is_allowed(Some(&outside), &allowed()));
    }
}

#[cfg(test)]
mod entry_tests {
    use super::*;

    #[test]
    fn given_allowlists_with_bare_unit_names_when_targets_are_checked_then_units_compare_completed() {
        // GIVEN allowlists as the docs show them: a unit with and one without its type
        let mut collector = LogCollector::new();
        collector.set_allowed_journal_units(vec!["nginx.service".to_string(), "sshd".to_string()]);
        collector.set_allowed_event_channels(vec!["System".to_string()]);

        // WHEN targets are checked
        // THEN a unit is allowed by either spelling, on either side
        for unit in ["sshd", "sshd.service", "nginx", "nginx.service"] {
            assert!(collector.allowlisted(LogSource::Journal, unit), "{unit}");
        }
        assert!(!collector.allowlisted(LogSource::Journal, "sshd.socket"));
        assert!(!collector.allowlisted(LogSource::Journal, "cron"));
        // AND a channel by any case, but no other channel
        assert!(collector.allowlisted(LogSource::EventLog, "system"));
        assert!(!collector.allowlisted(LogSource::EventLog, "Security"));
        // AND files never by these lists
        assert!(!collector.allowlisted(LogSource::File, "sshd"));
    }

    #[test]
    fn given_a_multi_line_message_when_made_an_entry_line_then_each_line_break_run_becomes_one_space() {
        // GIVEN a message laid out over several lines, as Security events are
        let message = "An account failed to log on.\r\n\r\nSubject:\r\n\tSecurity ID:\t\tS-1-5-18\r\n";

        // WHEN it is made the line a pattern is matched against
        // THEN it reads as one line, with spacing inside a line kept and the end trimmed
        assert_eq!(
            entry_line(message),
            "An account failed to log on. Subject: Security ID:\t\tS-1-5-18"
        );
        assert_eq!(entry_line("one\ntwo\rthree"), "one two three");
        assert_eq!(entry_line("plain  text"), "plain  text");
        assert_eq!(entry_line(""), "");
    }

    #[test]
    fn given_a_line_break_run_that_crosses_the_line_limit_when_made_an_entry_line_then_it_still_folds_to_one_space() {
        // GIVEN a message whose line break is followed by more white space than a line holds
        let message = format!("err\n{}NEEDLE", " ".repeat(MAX_LINE_LEN + 100));

        // WHEN it is made an entry line
        // THEN the whole run folds, so what follows it is still matched
        assert_eq!(entry_line(&message), "err NEEDLE");
    }

    #[test]
    fn given_a_message_longer_than_a_line_when_made_an_entry_line_then_it_is_cut_at_a_character_boundary() {
        // GIVEN a message of two-byte characters past the line limit, and one of spaces
        let long = "é".repeat(MAX_LINE_LEN);
        let spaces = format!("a{}b", " ".repeat(MAX_LINE_LEN * 2));

        // WHEN each is made an entry line
        let cut = entry_line(&long);
        let cut_spaces = entry_line(&spaces);

        // THEN both stop at the limit, without splitting a character
        assert_eq!(cut.len(), MAX_LINE_LEN);
        assert!(cut.chars().all(|c| c == 'é'));
        assert_eq!(cut_spaces.len(), MAX_LINE_LEN);
    }

    #[test]
    fn given_a_watch_reading_entries_when_its_budget_is_spent_then_it_may_take_no_more() {
        // GIVEN a fresh budget
        let mut budget = EntryBudget::new();
        assert_eq!(budget.entries_left(), MAX_MATCHES_PER_TICK);

        // WHEN entries are recorded, some of them matches
        for _ in 0..10 {
            budget.record(10, true);
        }
        // THEN the matches left bound how many entries may still be taken
        assert_eq!(budget.entries_left(), MAX_MATCHES_PER_TICK - 10);

        // AND WHEN the matches run out, or the bytes do, nothing more may be taken
        let mut matched_out = EntryBudget::new();
        (0..MAX_MATCHES_PER_TICK).for_each(|_| matched_out.record(1, true));
        assert_eq!(matched_out.entries_left(), 0);
        let mut bytes_out = EntryBudget::new();
        bytes_out.record(usize::try_from(MAX_BYTES_PER_TICK).unwrap(), false);
        assert_eq!(bytes_out.entries_left(), 0);

        // AND entries that do not match are bounded by the entry cap
        let mut quiet = EntryBudget::new();
        (0..MAX_ENTRIES_PER_TICK).for_each(|_| quiet.record(1, false));
        assert_eq!(quiet.entries_left(), 0);
    }
}
