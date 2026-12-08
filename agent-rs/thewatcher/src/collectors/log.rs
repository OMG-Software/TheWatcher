//! Log file tailing with regex matches sent as `LOG_MATCH` frames (port of
//! `agent/collectors/log_collector.*`). SEC-10: only files under the
//! agent-local `LOG_ALLOWED_DIRS` allowlist are read; an empty allowlist
//! disables log monitoring (fail closed).
//!
//! The collection thread owns the collector (issue #87), so there is no
//! locking here: every method takes `&mut self`.

use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::io;
use std::path::{Component, Path, PathBuf};

use regex::bytes::{Regex, RegexBuilder};

use super::Collector;
use crate::collector_config::LogMonitorConfig;
use crate::log_pattern::check_log_pattern;
use crate::metrics::SystemMetrics;
use crate::proto::LogMatch;

// SEC-10 hard bounds. The server supplies path + pattern; without these caps a
// hostile or careless configuration could make the agent read arbitrary
// amounts of data inside its collection thread.
const MAX_PATTERN_LEN: usize = 256;
const MAX_LINE_LEN: usize = 64 * 1024;
const MAX_MATCHES_PER_TICK: usize = 100;
const MAX_BYTES_PER_TICK: u64 = 1024 * 1024;
const READ_CHUNK_SIZE: usize = 64 * 1024;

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

// ── Tailing ──────────────────────────────────────────────────────────────────

/// Identifies one watch (path + indicator + pattern). The same file may feed
/// several indicators, and each keeps its own read position.
type WatchKey = (String, String, String);

fn watch_key(config: &LogMonitorConfig) -> WatchKey {
    (
        config.path.clone(),
        config.indicator_name.clone(),
        config.pattern.clone(),
    )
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

fn emit_if_match(line: &[u8], regex: &Regex, config: &LogMonitorConfig, pending: &mut Vec<LogMatch>) {
    if line.is_empty() || !regex.is_match(line) {
        return;
    }
    // The wire carries text, so bytes that are not UTF-8 are replaced.
    let matched_line = String::from_utf8_lossy(line).into_owned();
    log::debug!(
        "LogCollector match indicator={} path={} line={}",
        config.indicator_name,
        config.path,
        matched_line.chars().take(80).collect::<String>()
    );
    pending.push(LogMatch {
        indicator_name: config.indicator_name.clone(),
        path: config.path.clone(),
        matched_line,
        severity: config.severity.clone(),
    });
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
                    emit_if_match(&line, regex, config, pending);
                }
                line.clear();
                discarding = false;
                line_start = pos;
            } else if discarding {
                // Dropping the rest of an over-long line.
            } else if line.len() < MAX_LINE_LEN {
                line.push(byte);
            } else {
                emit_if_match(&line, regex, config, pending);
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

    // Byte-oriented and ASCII-only classes, like the C++ std::regex on narrow
    // characters: "." matches any byte, so non-UTF-8 lines still match.
    let regex = match RegexBuilder::new(&config.pattern).unicode(false).build() {
        Ok(regex) => regex,
        Err(error) => {
            log::warn!("LogCollector invalid regex pattern={} error={error}", config.pattern);
            return;
        }
    };
    read_new_lines(&file, state, &regex, config, pending);
}

/// Tails the configured files and queues regex matches for the agent to send.
#[derive(Debug, Default)]
pub struct LogCollector {
    configs: Vec<LogMonitorConfig>,
    allowed_dirs: Vec<PathBuf>,
    /// One entry per watch (path + indicator + pattern), not per path.
    states: HashMap<WatchKey, FileState>,
    pending: Vec<LogMatch>,
}

impl LogCollector {
    pub fn new() -> Self {
        Self::default()
    }

    /// Replaces the monitored files; read state of dropped watches is discarded.
    pub fn set_configs(&mut self, configs: Vec<LogMonitorConfig>) {
        self.configs = configs;
        let configs = &self.configs;
        self.states
            .retain(|key, _| configs.iter().any(|config| watch_key(config) == *key));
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

    /// Reads new complete lines from every configured file and queues matches.
    /// Does nothing while the allowlist is empty (fail closed). Skips disabled
    /// or incomplete configs and over-long or refused patterns. An error on
    /// one file is logged and does not stop the others.
    pub fn tick(&mut self) {
        // SEC-10: with no allowlist configured the log monitor is disabled
        // outright. The monitored contents land on the dashboard, so an empty
        // allowlist must not fall back to "read anything".
        if self.allowed_dirs.is_empty() && !self.configs.is_empty() {
            log::warn!("Log monitoring disabled: LOG_ALLOWED_DIRS is not configured");
            return;
        }
        for config in &self.configs {
            if !config.enabled
                || config.path.is_empty()
                || config.pattern.is_empty()
                || config.indicator_name.is_empty()
            {
                continue;
            }
            if config.pattern.len() > MAX_PATTERN_LEN {
                log::warn!(
                    "LogCollector pattern too long path={} pattern_len={}",
                    config.path,
                    config.pattern.len()
                );
                continue;
            }
            if let Some(reason) = check_log_pattern(&config.pattern) {
                log::warn!("LogCollector pattern refused path={} reason={reason}", config.path);
                continue;
            }
            tail_file(&self.allowed_dirs, &mut self.states, &mut self.pending, config);
        }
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
