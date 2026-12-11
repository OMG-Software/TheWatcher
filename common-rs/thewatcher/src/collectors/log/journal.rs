//! The systemd journal as a log-monitor source (Linux).
//!
//! The agent reads the journal through libsystemd's `sd_journal_*` API, loaded
//! with `dlopen` the first time a journal monitor runs rather than linked
//! (ADR-0017): the agent still starts where there is no libsystemd (Alpine,
//! many containers), and only its journal monitors are skipped there, with a
//! warning.
//!
//! Each watch opens the local journal, as `journalctl` does, and filters it
//! to one unit the way `journalctl -u` filters it: the unit's own messages,
//! its core dumps and what systemd itself logs about it. A new watch starts
//! after the newest entry, so switching a monitor on does not replay history,
//! and each tick reads the entries that arrived since. The watch keeps the
//! cursor of the last entry it read, so a journal opened again after an error
//! goes on from there rather than from the newest entry; a watch on a unit
//! that had no entries when it started goes on from the first. The journal
//! follows rotation itself:
//! `sd_journal_get_fd` sets up inotify on the journal directories and
//! `sd_journal_process` picks up the files journald added.
//!
//! Each entry is matched as one line: `[<priority>] <identifier>: <message>`,
//! with the priority as syslog names it (`err`, `warning`, ...; `info` for an
//! entry without one, as `journalctl` shows it) and the identifier from
//! `SYSLOG_IDENTIFIER` (else `_COMM`), so `journalctl` and the monitor read
//! alike.

use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::ptr::NonNull;
use std::sync::OnceLock;
use std::thread::ThreadId;

use regex::bytes::Regex;

use super::{EntryBudget, MAX_LINE_LEN, emit_if_match, entry_line};
use crate::collector_config::LogMonitorConfig;
use crate::proto::LogMatch;

/// This machine's journal files only, as `journalctl` opens them by default.
/// Not `SD_JOURNAL_SYSTEM` too: with a persistent journal, journald files the
/// entries of a process running as a regular user (UID 1000 and up, such as a
/// service with `User=` an ordinary account) in that user's own
/// `user-<uid>.journal` (`SplitMode=uid`), which `SD_JOURNAL_SYSTEM` leaves
/// out. The unit match and the allowlist decide what is read.
const SD_JOURNAL_LOCAL_ONLY: c_int = 1 << 0;

/// `MESSAGE_ID` of the entry systemd-coredump writes for a crash.
const COREDUMP_MESSAGE_ID: &str = "fc2e22bc6ee647b6b90729ab34a250b1";

/// An `sd_journal`, which only libsystemd looks inside.
#[repr(C)]
struct SdJournal {
    _private: [u8; 0],
}

type OpenFn = unsafe extern "C" fn(*mut *mut SdJournal, c_int) -> c_int;
type CloseFn = unsafe extern "C" fn(*mut SdJournal);
type AddMatchFn = unsafe extern "C" fn(*mut SdJournal, *const c_void, usize) -> c_int;
type GetDataFn = unsafe extern "C" fn(*mut SdJournal, *const c_char, *mut *const c_void, *mut usize) -> c_int;
/// The many calls that take only the journal and return a count or `-errno`.
type JournalFn = unsafe extern "C" fn(*mut SdJournal) -> c_int;
type GetCursorFn = unsafe extern "C" fn(*mut SdJournal, *mut *mut c_char) -> c_int;
/// `sd_journal_seek_cursor` and `sd_journal_test_cursor`.
type CursorFn = unsafe extern "C" fn(*mut SdJournal, *const c_char) -> c_int;

/// The libsystemd functions the journal source calls.
struct Libsystemd {
    open: OpenFn,
    close: CloseFn,
    add_match: AddMatchFn,
    add_disjunction: JournalFn,
    seek_head: JournalFn,
    seek_tail: JournalFn,
    previous: JournalFn,
    next: JournalFn,
    get_data: GetDataFn,
    get_fd: JournalFn,
    process: JournalFn,
    get_cursor: GetCursorFn,
    seek_cursor: CursorFn,
    test_cursor: CursorFn,
    /// Since systemd 229; without them an unreadable journal is not told apart
    /// from a quiet one.
    has_runtime_files: Option<JournalFn>,
    has_persistent_files: Option<JournalFn>,
}

/// libsystemd, loaded the first time it is needed and kept for the life of the
/// process; the error says why it could not be loaded.
fn libsystemd() -> Result<&'static Libsystemd, &'static str> {
    static LIBRARY: OnceLock<Result<Libsystemd, String>> = OnceLock::new();
    LIBRARY.get_or_init(load).as_ref().map_err(String::as_str)
}

fn dl_error() -> String {
    // SAFETY: dlerror returns null or a NUL-terminated message that stays
    // valid until the next dl call on this thread; it is copied at once.
    let message = unsafe { libc::dlerror() };
    if message.is_null() {
        return "unknown error".to_string();
    }
    // SAFETY: non-null, so a NUL-terminated string (see above).
    unsafe { CStr::from_ptr(message) }.to_string_lossy().into_owned()
}

/// The function `name` in the library `handle`, or `None` when it has none.
///
/// # Safety
/// `handle` comes from `dlopen`, and `F` is the function pointer type of the C
/// function `name`.
unsafe fn symbol<F: Copy>(handle: *mut c_void, name: &CStr) -> Option<F> {
    const { assert!(size_of::<F>() == size_of::<*mut c_void>()) };
    // SAFETY: `handle` is a loaded library and `name` is NUL-terminated.
    let address = unsafe { libc::dlsym(handle, name.as_ptr()) };
    // SAFETY: a non-null address is the function `name`, of type `F` (the caller's promise).
    (!address.is_null()).then(|| unsafe { std::mem::transmute_copy::<*mut c_void, F>(&address) })
}

/// As [`symbol`], for a function the journal source cannot do without.
///
/// # Safety
/// As for [`symbol`].
unsafe fn required<F: Copy>(handle: *mut c_void, name: &CStr) -> Result<F, String> {
    // SAFETY: passed on from the caller.
    unsafe { symbol(handle, name) }.ok_or_else(|| format!("libsystemd.so.0 has no {}", name.to_string_lossy()))
}

fn load() -> Result<Libsystemd, String> {
    // SAFETY: a NUL-terminated library name. The library is never closed: its
    // functions are kept in a static for the life of the process.
    let handle = unsafe { libc::dlopen(c"libsystemd.so.0".as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
    if handle.is_null() {
        return Err(format!("cannot load libsystemd.so.0: {}", dl_error()));
    }
    // SAFETY: each type is the C signature of the function named with it, as
    // sd-journal(3) and its pages declare them.
    unsafe {
        Ok(Libsystemd {
            open: required::<OpenFn>(handle, c"sd_journal_open")?,
            close: required::<CloseFn>(handle, c"sd_journal_close")?,
            add_match: required::<AddMatchFn>(handle, c"sd_journal_add_match")?,
            add_disjunction: required::<JournalFn>(handle, c"sd_journal_add_disjunction")?,
            seek_head: required::<JournalFn>(handle, c"sd_journal_seek_head")?,
            seek_tail: required::<JournalFn>(handle, c"sd_journal_seek_tail")?,
            previous: required::<JournalFn>(handle, c"sd_journal_previous")?,
            next: required::<JournalFn>(handle, c"sd_journal_next")?,
            get_data: required::<GetDataFn>(handle, c"sd_journal_get_data")?,
            get_fd: required::<JournalFn>(handle, c"sd_journal_get_fd")?,
            process: required::<JournalFn>(handle, c"sd_journal_process")?,
            get_cursor: required::<GetCursorFn>(handle, c"sd_journal_get_cursor")?,
            seek_cursor: required::<CursorFn>(handle, c"sd_journal_seek_cursor")?,
            test_cursor: required::<CursorFn>(handle, c"sd_journal_test_cursor")?,
            has_runtime_files: symbol::<JournalFn>(handle, c"sd_journal_has_runtime_files"),
            has_persistent_files: symbol::<JournalFn>(handle, c"sd_journal_has_persistent_files"),
        })
    }
}

/// The text of a `-errno` libsystemd result.
fn errno_text(result: c_int) -> String {
    std::io::Error::from_raw_os_error(result.saturating_neg()).to_string()
}

/// The priority name of an entry with no `PRIORITY`, or one that is not 0-7:
/// `journalctl` shows such an entry as `info` (`LOG_INFO` in logs-show.c).
const DEFAULT_PRIORITY: &str = "info";

/// The syslog name of a journal `PRIORITY` value.
fn priority_name(priority: &[u8]) -> Option<&'static str> {
    const NAMES: [&str; 8] = ["emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"];
    match priority {
        [digit @ b'0'..=b'7'] => NAMES.get(usize::from(digit - b'0')).copied(),
        _ => None,
    }
}

/// The line an entry is matched as. It always starts with a priority, so a
/// pattern can anchor on one.
fn entry_text(priority: Option<&[u8]>, identifier: Option<&[u8]>, message: &[u8]) -> String {
    let mut text = String::with_capacity(message.len() + 32);
    text.push('[');
    text.push_str(priority.and_then(priority_name).unwrap_or(DEFAULT_PRIORITY));
    text.push_str("] ");
    if let Some(identifier) = identifier.filter(|identifier| !identifier.is_empty()) {
        text.push_str(&String::from_utf8_lossy(identifier));
        text.push_str(": ");
    }
    text.push_str(&String::from_utf8_lossy(message));
    text
}

/// An open journal, closed when dropped.
struct Journal {
    lib: &'static Libsystemd,
    handle: NonNull<SdJournal>,
    /// The thread that opened it: libsystemd allows no other to use it.
    thread: ThreadId,
}

// SAFETY: sd-journal(3) lets an `sd_journal` be used, and closed, only by the
// thread that opened it. Moving a `Journal` to another thread is still safe,
// because nothing there passes it to libsystemd: `JournalWatch::poll` opens a
// new journal rather than use one opened on another thread, and `Drop` leaves
// such a journal open rather than close it. Both checks run in release builds.
// (The agent never moves one: its collection thread owns every collector,
// issue #87, and `Send` is needed only because `Collector: Send`.)
unsafe impl Send for Journal {}

/// Where an opened journal is placed: its `next` returns the first entry the
/// watch has not read.
#[derive(Clone, Copy, Debug)]
enum Start<'a> {
    /// After the newest entry, so a new watch does not replay history.
    Newest,
    /// Before the first entry: the unit had none when the watch started, so
    /// every entry is newer than the watch.
    Head,
    /// After the entry `cursor` names, the last one the watch read.
    After(&'a CStr),
}

impl Journal {
    /// Opens the local journal filtered to `unit`, placed at `start`.
    fn open(lib: &'static Libsystemd, unit: &str, start: Start<'_>) -> Result<Self, String> {
        Self::open_matching(lib, start, |journal| journal.add_unit_matches(unit))
    }

    /// Opens the local journal filtered by the matches `add_matches` adds,
    /// placed at `start`.
    fn open_matching(
        lib: &'static Libsystemd,
        start: Start<'_>,
        add_matches: impl FnOnce(&Self) -> Result<(), String>,
    ) -> Result<Self, String> {
        let mut raw: *mut SdJournal = std::ptr::null_mut();
        // SAFETY: `raw` is a valid place for the new journal pointer.
        let result = unsafe { (lib.open)(&mut raw, SD_JOURNAL_LOCAL_ONLY) };
        let handle = NonNull::new(raw)
            .filter(|_| result >= 0)
            .ok_or_else(|| format!("sd_journal_open failed: {}", errno_text(result)))?;
        // From here the journal closes itself on every early return.
        let journal = Self {
            lib,
            handle,
            thread: std::thread::current().id(),
        };
        add_matches(&journal)?;
        // Sets up inotify, so `process` sees the files journald adds as it rotates.
        // SAFETY: an open journal.
        journal.check("sd_journal_get_fd", unsafe { (lib.get_fd)(journal.raw()) })?;
        if !journal.has_files() {
            return Err("no journal files are readable; add the agent's user to the systemd-journal group".to_string());
        }
        match start {
            Start::Newest => {
                // SAFETY: an open journal.
                journal.check("sd_journal_seek_tail", unsafe { (lib.seek_tail)(journal.raw()) })?;
                // Step back onto the newest entry, so `next` returns the first one written after it.
                if !journal.previous()? {
                    // The unit has no entry yet. From the tail, `next` would
                    // then return only the newest of the entries that arrive,
                    // skipping the rest; from the head of what matches
                    // (nothing so far) it returns each of them in turn.
                    journal.seek_head()?;
                }
            }
            Start::Head => journal.seek_head()?,
            Start::After(cursor) => journal.seek_after(cursor)?,
        }
        Ok(journal)
    }

    fn seek_head(&self) -> Result<(), String> {
        // SAFETY: an open journal.
        self.check("sd_journal_seek_head", unsafe { (self.lib.seek_head)(self.raw()) })
            .map(drop)
    }

    /// Moves to the previous entry; false at the start.
    fn previous(&self) -> Result<bool, String> {
        // SAFETY: an open journal.
        self.check("sd_journal_previous", unsafe { (self.lib.previous)(self.raw()) })
            .map(|moved| moved > 0)
    }

    /// Places the journal so `next` returns the first entry after the one
    /// `cursor` names, whether or not that entry is still in the journal.
    fn seek_after(&self, cursor: &CStr) -> Result<(), String> {
        // SAFETY: an open journal and a NUL-terminated cursor.
        self.check("sd_journal_seek_cursor", unsafe {
            (self.lib.seek_cursor)(self.raw(), cursor.as_ptr())
        })?;
        // `next` lands on the cursor's entry, or, when it has gone (vacuumed),
        // on the first entry after where it was.
        if !self.next()? {
            // Nothing there yet: the next entry to arrive is unread.
            return Ok(());
        }
        // SAFETY: an open journal on an entry, and a NUL-terminated cursor.
        let on_cursor = self.check("sd_journal_test_cursor", unsafe {
            (self.lib.test_cursor)(self.raw(), cursor.as_ptr())
        })? > 0;
        if on_cursor {
            // On the entry read last: `next` goes on from it.
            return Ok(());
        }
        // On an entry not read yet: step back, so `next` returns it.
        if !self.previous()? {
            self.seek_head()?;
        }
        Ok(())
    }

    /// The cursor of the current entry; `None` when the journal is not on one.
    fn cursor(&self) -> Option<CString> {
        let mut raw: *mut c_char = std::ptr::null_mut();
        // SAFETY: an open journal and a valid place for the new string.
        let result = unsafe { (self.lib.get_cursor)(self.raw(), &mut raw) };
        if result < 0 || raw.is_null() {
            return None;
        }
        // SAFETY: on success `raw` is a NUL-terminated string; it is copied here.
        let cursor = unsafe { CStr::from_ptr(raw) }.to_owned();
        // SAFETY: libsystemd allocated `raw` with malloc and gave it to the
        // caller to free; it is freed once, after the copy.
        unsafe { libc::free(raw.cast()) };
        Some(cursor)
    }

    /// True on the thread that opened the journal, the only one libsystemd
    /// lets use or close it.
    fn on_its_thread(&self) -> bool {
        std::thread::current().id() == self.thread
    }

    fn raw(&self) -> *mut SdJournal {
        debug_assert!(
            self.on_its_thread(),
            "an sd_journal is used only by the thread that opened it"
        );
        self.handle.as_ptr()
    }

    fn check(&self, call: &str, result: c_int) -> Result<c_int, String> {
        if result < 0 {
            Err(format!("{call} failed: {}", errno_text(result)))
        } else {
            Ok(result)
        }
    }

    /// False when libsystemd says it opened no journal file: the agent's user
    /// may read none. True when this libsystemd cannot say.
    fn has_files(&self) -> bool {
        let (Some(runtime), Some(persistent)) = (self.lib.has_runtime_files, self.lib.has_persistent_files) else {
            return true;
        };
        // SAFETY: an open journal.
        unsafe { runtime(self.raw()) > 0 || persistent(self.raw()) > 0 }
    }

    fn add_match(&self, field_and_value: &str) -> Result<(), String> {
        // SAFETY: an open journal and `len` bytes of "FIELD=value" (no NUL needed).
        let result =
            unsafe { (self.lib.add_match)(self.raw(), field_and_value.as_ptr().cast(), field_and_value.len()) };
        self.check("sd_journal_add_match", result).map(drop)
    }

    fn add_disjunction(&self) -> Result<(), String> {
        // SAFETY: an open journal.
        self.check("sd_journal_add_disjunction", unsafe {
            (self.lib.add_disjunction)(self.raw())
        })
        .map(drop)
    }

    /// The matches `journalctl -u` uses (`add_matches_for_unit`): matches on
    /// different fields are ANDed, and a disjunction starts an OR'd group.
    fn add_unit_matches(&self, unit: &str) -> Result<(), String> {
        // The unit's own processes.
        self.add_match(&format!("_SYSTEMD_UNIT={unit}"))?;
        // Its core dumps.
        self.add_disjunction()?;
        self.add_match(&format!("MESSAGE_ID={COREDUMP_MESSAGE_ID}"))?;
        self.add_match("_UID=0")?;
        self.add_match(&format!("COREDUMP_UNIT={unit}"))?;
        // What systemd logs about it ("Started ...", "Failed with result ...").
        self.add_disjunction()?;
        self.add_match("_PID=1")?;
        self.add_match(&format!("UNIT={unit}"))?;
        // What other root daemons log about it.
        self.add_disjunction()?;
        self.add_match("_UID=0")?;
        self.add_match(&format!("OBJECT_SYSTEMD_UNIT={unit}"))
    }

    /// Takes in the changes inotify reported (new and rotated files).
    fn process(&self) -> Result<(), String> {
        // SAFETY: an open journal; its inotify descriptor is non-blocking.
        self.check("sd_journal_process", unsafe { (self.lib.process)(self.raw()) })
            .map(drop)
    }

    /// Moves to the next entry; false at the end.
    fn next(&self) -> Result<bool, String> {
        // SAFETY: an open journal.
        self.check("sd_journal_next", unsafe { (self.lib.next)(self.raw()) })
            .map(|moved| moved > 0)
    }

    /// The value of `field` in the current entry, cut as [`field_value`] cuts
    /// it; `None` when the entry has none.
    fn field(&self, name: &CStr) -> Option<Vec<u8>> {
        let mut data: *const c_void = std::ptr::null();
        let mut length = 0usize;
        // SAFETY: an open journal on an entry, a NUL-terminated field name and
        // valid places for the result.
        let result = unsafe { (self.lib.get_data)(self.raw(), name.as_ptr(), &mut data, &mut length) };
        if result < 0 || data.is_null() {
            return None;
        }
        // SAFETY: on success `data` points at `length` bytes ("FIELD=value"),
        // valid until the journal moves; they are copied at once.
        let bytes = unsafe { std::slice::from_raw_parts(data.cast::<u8>(), length) };
        field_value(bytes, name).map(<[u8]>::to_vec)
    }

    /// The current entry as the line its pattern is matched against; `None`
    /// for an entry without a message.
    fn current_text(&self) -> Option<String> {
        let message = self.field(c"MESSAGE")?;
        let priority = self.field(c"PRIORITY");
        let identifier = self.field(c"SYSLOG_IDENTIFIER").or_else(|| self.field(c"_COMM"));
        Some(entry_text(priority.as_deref(), identifier.as_deref(), &message))
    }
}

impl Drop for Journal {
    fn drop(&mut self) {
        if !self.on_its_thread() {
            // Closing it here would use it from another thread. Its files stay
            // open until the agent exits; only a collector moved between
            // threads gets here, and the agent moves none.
            log::warn!("LogCollector leaves a journal open: it was opened on another thread");
            return;
        }
        // SAFETY: the journal is open, on the thread that opened it, and
        // owned here alone, so it is closed once.
        unsafe { (self.lib.close)(self.raw()) };
    }
}

/// The value in `data` ("NAME=value"), cut to [`MAX_LINE_LEN`] bytes: the
/// longest line a pattern is matched against, and so the most of an entry a
/// tick's byte budget counts. libsystemd's data threshold (64 KiB by default)
/// is only a hint, and it may return a field whole, so a message of many
/// megabytes would otherwise be copied whole.
fn field_value<'a>(data: &'a [u8], name: &CStr) -> Option<&'a [u8]> {
    let value = data.get(name.to_bytes().len() + 1..)?;
    Some(&value[..value.len().min(MAX_LINE_LEN)])
}

/// One journal monitor: its unit, compiled pattern and open journal.
pub(super) struct JournalWatch {
    unit: String,
    regex: Regex,
    /// `None` until the first tick, and again after an error (the next tick
    /// opens the journal again, after `cursor`).
    journal: Option<Journal>,
    /// The last entry read; before the first, the newest entry when the
    /// watch started. `None` once started only when the unit had none then.
    cursor: Option<CString>,
    /// True once the journal has been opened.
    started: bool,
}

impl std::fmt::Debug for JournalWatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JournalWatch")
            .field("unit", &self.unit)
            .field("open", &self.journal.is_some())
            .finish_non_exhaustive()
    }
}

impl JournalWatch {
    pub(super) fn new(unit: String, regex: Regex) -> Self {
        Self {
            unit,
            regex,
            journal: None,
            cursor: None,
            started: false,
        }
    }

    /// Queues the matches among the entries written since the last tick. The
    /// first tick only opens the journal, so a new watch starts after the
    /// newest entry.
    pub(super) fn poll(&mut self, config: &LogMonitorConfig, location: &str, pending: &mut Vec<LogMatch>) {
        if self.journal.as_ref().is_some_and(|journal| !journal.on_its_thread()) {
            // libsystemd lets only the thread that opened a journal use it:
            // open another here, after the last entry read.
            log::warn!(
                "LogCollector journal unit={} was opened on another thread; opening it again",
                self.unit
            );
            self.journal = None;
        }
        let Some(journal) = &self.journal else {
            let start = match (&self.cursor, self.started) {
                (Some(cursor), _) => Start::After(cursor),
                (None, true) => Start::Head,
                (None, false) => Start::Newest,
            };
            let opened = libsystemd()
                .map_err(str::to_string)
                .and_then(|lib| Journal::open(lib, &self.unit, start));
            match opened {
                Ok(journal) => {
                    // On the entry it starts after, if any: the place to go on
                    // from should the journal fail before reading one.
                    if let Some(cursor) = journal.cursor() {
                        self.cursor = Some(cursor);
                    }
                    self.started = true;
                    self.journal = Some(journal);
                }
                Err(error) => log::warn!("LogCollector cannot read the journal unit={} error={error}", self.unit),
            }
            return;
        };
        if let Err(error) = read(journal, &self.regex, config, location, pending, &mut self.cursor) {
            log::warn!(
                "LogCollector journal read failed unit={} error={error}; opening it again",
                self.unit
            );
            self.journal = None;
        }
    }
}

/// Reads entries until the journal has no more or the tick's budget is spent.
/// `next` moves one entry at a time, so an entry not read stays for the next
/// tick. `cursor` is moved to the last entry read, even when reading fails.
fn read(
    journal: &Journal,
    regex: &Regex,
    config: &LogMonitorConfig,
    location: &str,
    pending: &mut Vec<LogMatch>,
    cursor: &mut Option<CString>,
) -> Result<(), String> {
    journal.process()?;
    let mut budget = EntryBudget::new();
    let mut moved = false;
    let result = loop {
        if budget.entries_left() == 0 {
            break Ok(());
        }
        match journal.next() {
            Ok(true) => moved = true,
            Ok(false) => break Ok(()),
            Err(error) => break Err(error),
        }
        let Some(text) = journal.current_text() else {
            budget.record(0, false);
            continue;
        };
        let line = entry_line(&text);
        let matched = emit_if_match(line.as_bytes(), regex, config, location, pending);
        // The bytes read, not the folded line: a message of mostly white space
        // folds to little but still cost its whole length to copy.
        budget.record(text.len(), matched);
    };
    if moved && let Some(last) = journal.cursor() {
        *cursor = Some(last);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn given_journal_priorities_when_named_then_they_read_as_syslog_names_them() {
        assert_eq!(priority_name(b"0"), Some("emerg"));
        assert_eq!(priority_name(b"3"), Some("err"));
        assert_eq!(priority_name(b"4"), Some("warning"));
        assert_eq!(priority_name(b"7"), Some("debug"));
        assert_eq!(priority_name(b"8"), None);
        assert_eq!(priority_name(b"03"), None);
        assert_eq!(priority_name(b""), None);
    }

    #[test]
    fn given_entry_fields_when_its_text_is_built_then_priority_and_identifier_lead_the_message() {
        // GIVEN entries with and without a priority and identifier
        // WHEN their text is built
        // THEN it reads as journalctl shows the entry, with the priority first
        assert_eq!(
            entry_text(Some(b"3"), Some(b"nginx"), b"open() \"/x\" failed"),
            "[err] nginx: open() \"/x\" failed"
        );
        assert_eq!(entry_text(Some(b"6"), None, b"hello"), "[info] hello");
        assert_eq!(entry_text(Some(b"4"), Some(b""), b"bare"), "[warning] bare");
    }

    #[test]
    fn given_an_entry_without_a_valid_priority_when_its_text_is_built_then_it_reads_as_info() {
        // GIVEN entries with no PRIORITY field, or one outside 0-7
        // WHEN their text is built
        // THEN each still leads with a priority, info, as journalctl shows them
        assert_eq!(
            entry_text(None, Some(b"systemd"), b"Started nginx.service."),
            "[info] systemd: Started nginx.service."
        );
        assert_eq!(entry_text(Some(b"9"), Some(b"app"), b"odd"), "[info] app: odd");
        assert_eq!(entry_text(None, None, b"bad \xff byte"), "[info] bad \u{fffd} byte");
    }

    /// The unit journald files this process's entries under, as
    /// `tests/collectors_log_journal.rs` finds it.
    fn own_unit() -> Option<String> {
        let cgroup = std::fs::read_to_string("/proc/self/cgroup").ok()?;
        let path = cgroup.lines().find_map(|line| line.strip_prefix("0::"))?;
        path.split('/')
            .filter(|part| !part.is_empty() && !part.ends_with(".slice"))
            .find(|part| part.ends_with(".service") || part.ends_with(".scope"))
            .map(str::to_string)
    }

    const STDOUT_SOCKET: &str = "/run/systemd/journal/stdout";

    /// Logs a warning from this process, as `tests/collectors_log_journal.rs` does.
    fn log_warning(message: &str) {
        log_as("thewatcher-test", message);
    }

    /// Logs a warning from this process under the syslog identifier `identifier`.
    fn log_as(identifier: &str, message: &str) {
        use std::io::Write;
        let mut stream = std::os::unix::net::UnixStream::connect(STDOUT_SOCKET).expect("connect to journald");
        write!(stream, "{identifier}\n\n4\n0\n0\n0\n0\n{message}\n").expect("write to journald");
    }

    #[test]
    fn given_a_field_when_its_value_is_taken_then_it_is_cut_to_the_line_limit() {
        // GIVEN a short field, one of the line limit and one far beyond it
        let short = b"MESSAGE=hello".to_vec();
        let at_limit = [b"MESSAGE=".as_slice(), &vec![b'a'; MAX_LINE_LEN]].concat();
        let huge = [b"MESSAGE=".as_slice(), &vec![b'a'; 4 * 1024 * 1024]].concat();

        // WHEN their values are taken
        // THEN the name is dropped and nothing beyond the limit is kept
        assert_eq!(field_value(&short, c"MESSAGE"), Some(b"hello".as_slice()));
        assert_eq!(field_value(&at_limit, c"MESSAGE").map(<[u8]>::len), Some(MAX_LINE_LEN));
        assert_eq!(field_value(&huge, c"MESSAGE").map(<[u8]>::len), Some(MAX_LINE_LEN));
        // AND data too short to hold the name has no value
        assert_eq!(field_value(b"MESS", c"MESSAGE"), None);
    }

    #[test]
    fn given_a_watch_moved_to_another_thread_when_polled_there_then_it_reads_with_a_journal_of_its_own() {
        let Some(unit) = own_unit().filter(|_| std::path::Path::new(STDOUT_SOCKET).exists()) else {
            eprintln!("SKIPPED: not in a systemd unit with journald; the journal scenario cannot run here");
            return;
        };
        // GIVEN a watch that opened its journal on this thread
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let token = format!("twtest-moved-{}-{nanos}", std::process::id());
        let config = LogMonitorConfig {
            pattern: token.clone(),
            indicator_name: "moved".to_string(),
            severity: "amber".to_string(),
            source: "journal".to_string(),
            target: unit.clone(),
            ..LogMonitorConfig::default()
        };
        let mut watch = JournalWatch::new(unit, Regex::new(&token).expect("pattern"));
        watch.poll(&config, "journal:test", &mut Vec::new());
        if watch.journal.is_none() {
            eprintln!("SKIPPED: the journal is not readable here; the journal scenario cannot run here");
            return;
        }

        // WHEN an entry is written and the watch is polled on another thread
        log_warning(&format!("moved {token}"));
        let (pending, own_journal) = std::thread::spawn(move || {
            let mut pending = Vec::new();
            poll_until(&mut watch, &config, &mut pending, 1);
            let own_journal = watch.journal.as_ref().is_some_and(Journal::on_its_thread);
            (pending, own_journal)
        })
        .join()
        .expect("the other thread");

        // THEN it reads there with a journal that thread opened, from where it had got to
        assert!(
            own_journal,
            "the journal opened on the first thread is not used on the other"
        );
        let lines: Vec<_> = pending.iter().map(|m| m.matched_line.as_str()).collect();
        assert_eq!(lines, [format!("[warning] thewatcher-test: moved {token}")]);
    }

    #[test]
    fn given_a_match_with_no_history_when_several_entries_arrive_then_each_is_read_in_order() {
        if !std::path::Path::new(STDOUT_SOCKET).exists() {
            eprintln!("SKIPPED: no journald here; the journal scenario cannot run here");
            return;
        }
        let Ok(lib) = libsystemd() else {
            eprintln!("SKIPPED: no libsystemd here; the journal scenario cannot run here");
            return;
        };
        // GIVEN a journal opened as a new watch opens one, on a match nothing
        // has ever been logged under: a fresh syslog identifier
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let identifier = format!("twtest-empty-{}-{nanos}", std::process::id());
        let field = format!("SYSLOG_IDENTIFIER={identifier}");
        let journal = match Journal::open_matching(lib, Start::Newest, |journal| journal.add_match(&field)) {
            Ok(journal) => journal,
            Err(error) => {
                eprintln!("SKIPPED: {error}; the journal scenario cannot run here");
                return;
            }
        };
        assert!(
            journal.cursor().is_none(),
            "a match with no history leaves the journal on no entry"
        );

        // WHEN three entries arrive under it
        for n in 1..=3 {
            log_as(&identifier, &format!("entry {n}"));
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let mut texts = Vec::new();
        while texts.len() < 3 && std::time::Instant::now() < deadline {
            journal.process().expect("process");
            while journal.next().expect("next") {
                texts.extend(journal.current_text());
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }

        // THEN all three are read, in order: from the tail, `next` would give only the newest
        assert_eq!(texts, [1, 2, 3].map(|n| format!("[warning] {identifier}: entry {n}")));
    }

    /// Polls until `pending` holds `count` matches or a few seconds pass.
    fn poll_until(watch: &mut JournalWatch, config: &LogMonitorConfig, pending: &mut Vec<LogMatch>, count: usize) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while pending.len() < count && std::time::Instant::now() < deadline {
            watch.poll(config, "journal:test", pending);
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    }

    #[test]
    fn given_a_watch_whose_journal_failed_when_opened_again_then_entries_written_meanwhile_are_read() {
        let Some(unit) = own_unit().filter(|_| std::path::Path::new(STDOUT_SOCKET).exists()) else {
            eprintln!("SKIPPED: not in a systemd unit with journald; the journal scenario cannot run here");
            return;
        };
        // GIVEN a watch on this process's unit that has opened its journal
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let token = format!("twtest-reopen-{}-{nanos}", std::process::id());
        let config = LogMonitorConfig {
            pattern: token.clone(),
            indicator_name: "reopen".to_string(),
            severity: "amber".to_string(),
            source: "journal".to_string(),
            target: unit.clone(),
            ..LogMonitorConfig::default()
        };
        let mut watch = JournalWatch::new(unit, Regex::new(&token).expect("pattern"));
        let mut pending = Vec::new();
        watch.poll(&config, "journal:test", &mut pending);
        if watch.journal.is_none() {
            eprintln!("SKIPPED: the journal is not readable here; the journal scenario cannot run here");
            return;
        }

        // WHEN the journal fails before an entry is read and one is written
        // before it is opened again
        watch.journal = None;
        log_warning(&format!("first {token}"));
        poll_until(&mut watch, &config, &mut pending, 1);
        // AND it fails again after reading that one, and another is written meanwhile
        watch.journal = None;
        log_warning(&format!("second {token}"));
        poll_until(&mut watch, &config, &mut pending, 2);

        // THEN both are read, once each and in order
        let lines: Vec<_> = pending.iter().map(|m| m.matched_line.as_str()).collect();
        assert_eq!(
            lines,
            [
                format!("[warning] thewatcher-test: first {token}"),
                format!("[warning] thewatcher-test: second {token}"),
            ]
        );
    }
}
