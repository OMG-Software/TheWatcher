//! Who is logged in to the host.
//!
//! On Linux with systemd the sessions come from systemd-logind, through
//! libsystemd's `sd-login` API (loaded at runtime, ADR-0017); elsewhere on
//! Linux, or when logind cannot be asked, from the `utmp` file `who` reads.
//! Some distributions no longer keep `utmp`, and musl never writes it, so
//! neither source is enough alone. On Windows they come from the Remote
//! Desktop Services API, which also covers the console.
//!
//! Only people count: login screens, lock screens, background sessions (cron)
//! and sessions already closing are left out. A session that is locked or, on
//! Windows, disconnected is still logged in and does count.
//!
//! When no source can answer, `available` stays false, so the server shows "no
//! data" instead of taking silence for "no one is logged in".

use super::Collector;
use crate::metrics::{LoginMetrics, LoginSession, SystemMetrics};

#[derive(Debug, Default)]
pub struct LoginCollector {
    /// The last failure logged, so the same one is not repeated every pass.
    last_error: Option<String>,
}

impl LoginCollector {
    pub fn new() -> Self {
        Self::default()
    }
}

impl Collector for LoginCollector {
    fn name(&self) -> &'static str {
        "logins"
    }

    fn update(&mut self, metrics: &mut SystemMetrics) -> anyhow::Result<()> {
        match platform::read_sessions() {
            Ok(sessions) => {
                log::trace!("Login collector updated sessions={}", sessions.len());
                self.last_error = None;
                metrics.logins = LoginMetrics {
                    available: true,
                    sessions,
                };
            }
            Err(reason) => {
                metrics.logins = LoginMetrics::default();
                if self.last_error.as_ref() != Some(&reason) {
                    log::warn!("Login collector cannot tell who is logged in: {reason}");
                    self.last_error = Some(reason);
                }
            }
        }
        Ok(())
    }
}

// ── systemd-logind ───────────────────────────────────────────────────────────

/// Whether a logind session of this class and state is a person logged in.
///
/// People have the class `user` or one of its variants (`user-early` for root,
/// `user-light`). `user-incomplete` is a login still being let in; `greeter`,
/// `lock-screen`, `background` and `manager` are not logins at all. A
/// `closing` session has logged out and only left processes behind.
pub fn is_login_session(class: &str, state: &str) -> bool {
    let is_user = class == "user" || (class.starts_with("user-") && class != "user-incomplete");
    is_user && state != "closing"
}

// ── utmp ─────────────────────────────────────────────────────────────────────

/// The size and time fields of a `struct utmp` record. With glibc they differ by
/// architecture: 64-bit ports that must share the file with 32-bit programs
/// (x86-64 among them) keep 32-bit times, the others (aarch64) do not. musl has
/// 64-bit times on all of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UtmpLayout {
    /// 384-byte records with 32-bit times.
    Compat32,
    /// 400-byte records with 64-bit times.
    Native64,
}

impl UtmpLayout {
    /// The layout of the C library and architecture this build is for.
    #[cfg(target_os = "linux")]
    pub const HOST: Self = if size_of::<libc::utmpx>() == Self::Native64.record_size() {
        Self::Native64
    } else {
        Self::Compat32
    };

    pub const fn record_size(self) -> usize {
        match self {
            Self::Compat32 => 384,
            Self::Native64 => 400,
        }
    }

    fn login_time_ms(self, record: &[u8]) -> u64 {
        let seconds = match self {
            Self::Compat32 => i64::from(i32::from_ne_bytes(field(record, 340))),
            Self::Native64 => i64::from_ne_bytes(field(record, 344)),
        };
        u64::try_from(seconds).unwrap_or(0).saturating_mul(1000)
    }
}

/// `N` bytes of `record` from `offset`; zeros when it is too short.
fn field<const N: usize>(record: &[u8], offset: usize) -> [u8; N] {
    record
        .get(offset..offset + N)
        .and_then(|bytes| bytes.try_into().ok())
        .unwrap_or([0; N])
}

/// A fixed-size text field, up to its first NUL.
fn text_field(record: &[u8], offset: usize, length: usize) -> String {
    let bytes = record.get(offset..offset + length).unwrap_or_default();
    let end = bytes.iter().position(|&byte| byte == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

/// `ut_type` of a slot never used.
const UTMP_EMPTY: i16 = 0;
/// `ut_type` of a user's login.
const UTMP_USER_PROCESS: i16 = 7;

/// The logins in the bytes of a `utmp` file. `is_alive` says whether a process
/// still runs: a login whose process died without tidying up is not one.
///
/// `None` when the file has no record of any kind, or ends inside one: what
/// was cut off could have been a login. A system that keeps `utmp`
/// records at least its boot there, so an empty file is one nobody writes to
/// (Alpine), and says nothing about who is logged in.
pub fn parse_utmp(bytes: &[u8], layout: UtmpLayout, is_alive: impl Fn(i32) -> bool) -> Option<Vec<LoginSession>> {
    let records = bytes.chunks_exact(layout.record_size());
    if !records.remainder().is_empty() {
        return None;
    }
    let mut any_record = false;
    let mut sessions = Vec::new();
    for record in records {
        let record_type = i16::from_ne_bytes(field(record, 0));
        any_record |= record_type != UTMP_EMPTY;
        if record_type != UTMP_USER_PROCESS || !is_alive(i32::from_ne_bytes(field(record, 4))) {
            continue;
        }
        let username = text_field(record, 44, 32);
        if username.is_empty() {
            continue;
        }
        // A host of ":0" is the local X display, not somewhere else.
        let host = text_field(record, 76, 256);
        sessions.push(LoginSession {
            username,
            terminal: text_field(record, 8, 32),
            remote_host: if host.starts_with(':') { String::new() } else { host },
            login_time_ms: layout.login_time_ms(record),
        });
    }
    any_record.then_some(sessions)
}

// ── Linux ────────────────────────────────────────────────────────────────────

#[cfg(target_os = "linux")]
mod platform {
    use std::ffi::{CStr, CString, c_char, c_int};
    use std::path::Path;
    use std::sync::OnceLock;

    use super::{UtmpLayout, is_login_session, parse_utmp};
    use crate::collectors::libsystemd::{open_library, required, symbol};
    use crate::collectors::process::uid_to_name;
    use crate::metrics::LoginSession;

    type GetSessionsFn = unsafe extern "C" fn(*mut *mut *mut c_char) -> c_int;
    /// The getters that return one string the caller frees.
    type GetTextFn = unsafe extern "C" fn(*const c_char, *mut *mut c_char) -> c_int;
    type GetUidFn = unsafe extern "C" fn(*const c_char, *mut libc::uid_t) -> c_int;
    type GetTimeFn = unsafe extern "C" fn(*const c_char, *mut u64) -> c_int;

    /// The `sd-login(3)` functions the collector calls.
    struct SdLogin {
        get_sessions: GetSessionsFn,
        get_class: GetTextFn,
        get_state: GetTextFn,
        get_uid: GetUidFn,
        get_tty: GetTextFn,
        get_remote_host: GetTextFn,
        /// Since systemd 254; without it the login time is not known.
        get_start_time: Option<GetTimeFn>,
    }

    fn load() -> Result<SdLogin, String> {
        let handle = open_library()?;
        // SAFETY: each type is the C signature of the function named with it, as
        // sd_get_sessions(3) and sd_session_is_active(3) declare them.
        unsafe {
            Ok(SdLogin {
                get_sessions: required::<GetSessionsFn>(handle, c"sd_get_sessions")?,
                get_class: required::<GetTextFn>(handle, c"sd_session_get_class")?,
                get_state: required::<GetTextFn>(handle, c"sd_session_get_state")?,
                get_uid: required::<GetUidFn>(handle, c"sd_session_get_uid")?,
                get_tty: required::<GetTextFn>(handle, c"sd_session_get_tty")?,
                get_remote_host: required::<GetTextFn>(handle, c"sd_session_get_remote_host")?,
                get_start_time: symbol::<GetTimeFn>(handle, c"sd_session_get_start_time"),
            })
        }
    }

    /// Takes over a string libsystemd allocated; `None` for null.
    ///
    /// # Safety
    /// `text` is null or a NUL-terminated string from `malloc` that nothing else uses.
    unsafe fn take_string(text: *mut c_char) -> Option<CString> {
        if text.is_null() {
            return None;
        }
        // SAFETY: non-null, so a NUL-terminated string (the caller's promise).
        let copy = unsafe { CStr::from_ptr(text) }.to_owned();
        // SAFETY: from malloc and not used again (the caller's promise).
        unsafe { libc::free(text.cast()) };
        Some(copy)
    }

    impl SdLogin {
        fn session_ids(&self) -> Result<Vec<CString>, String> {
            let mut list: *mut *mut c_char = std::ptr::null_mut();
            // SAFETY: `list` is a valid place for the result.
            let count = unsafe { (self.get_sessions)(&mut list) };
            if count < 0 {
                let error = std::io::Error::from_raw_os_error(count.saturating_neg());
                return Err(format!("sd_get_sessions failed: {error}"));
            }
            // Null stands for an empty array.
            if list.is_null() {
                return Ok(Vec::new());
            }
            // SAFETY: on success the array holds `count` entries.
            let entries = unsafe { std::slice::from_raw_parts(list, usize::try_from(count).unwrap_or(0)) };
            let ids = entries
                .iter()
                // SAFETY: every entry is a string the caller owns, and is taken once.
                .filter_map(|&id| unsafe { take_string(id) })
                .collect();
            // SAFETY: the array is the caller's to free as well, and `entries` is not used again.
            unsafe { libc::free(list.cast()) };
            Ok(ids)
        }

        /// One string property, or the (negative) error code.
        fn text(getter: GetTextFn, id: &CStr) -> Result<String, c_int> {
            let mut value: *mut c_char = std::ptr::null_mut();
            // SAFETY: `id` is NUL-terminated and `value` a valid place for the result.
            let code = unsafe { getter(id.as_ptr(), &mut value) };
            if code < 0 {
                return Err(code);
            }
            // SAFETY: on success `value` is null or a string the caller owns.
            unsafe { take_string(value) }
                .map(|text| text.to_string_lossy().into_owned())
                .ok_or(-libc::ENODATA)
        }

        /// The session, or `None` when it is no login or ended while being
        /// read. Any other failure is an error: a session that cannot be read
        /// may be a login, and leaving it out would say that it is not.
        fn session(&self, id: &CStr) -> Result<Option<LoginSession>, String> {
            match self.read_session(id) {
                Ok(session) => Ok(session),
                // How sd-login(3) says that there is no such session.
                Err(code) if code == -libc::ENXIO => Ok(None),
                Err(code) => Err(format!(
                    "cannot read session {}: {}",
                    id.to_string_lossy(),
                    std::io::Error::from_raw_os_error(code.saturating_neg())
                )),
            }
        }

        fn read_session(&self, id: &CStr) -> Result<Option<LoginSession>, c_int> {
            let class = Self::text(self.get_class, id)?;
            let state = Self::text(self.get_state, id)?;
            if !is_login_session(&class, &state) {
                return Ok(None);
            }
            let mut uid: libc::uid_t = 0;
            // SAFETY: `id` is NUL-terminated and `uid` a valid place for the result.
            let code = unsafe { (self.get_uid)(id.as_ptr(), &mut uid) };
            if code < 0 {
                return Err(code);
            }
            // The rest only describes the login, which counts without it.
            let mut started_us = 0u64;
            if let Some(get_start_time) = self.get_start_time {
                // SAFETY: `id` is NUL-terminated and `started_us` a valid place for the result.
                if unsafe { get_start_time(id.as_ptr(), &mut started_us) } < 0 {
                    started_us = 0;
                }
            }
            Ok(Some(LoginSession {
                username: uid_to_name(uid),
                terminal: Self::text(self.get_tty, id).unwrap_or_default(),
                remote_host: Self::text(self.get_remote_host, id).unwrap_or_default(),
                login_time_ms: started_us / 1000,
            }))
        }
    }

    /// logind's sessions, or why it cannot be asked. The library is loaded once.
    fn read_logind() -> Result<Vec<LoginSession>, String> {
        static LIBRARY: OnceLock<Result<SdLogin, String>> = OnceLock::new();
        // logind keeps its sessions here; without the directory it is not
        // running, and sd_get_sessions would answer "none" rather than fail.
        if !Path::new("/run/systemd/sessions").is_dir() {
            return Err("systemd-logind is not running".to_string());
        }
        let library = LIBRARY.get_or_init(load).as_ref().map_err(Clone::clone)?;
        let ids = library.session_ids()?;
        ids.iter().filter_map(|id| library.session(id).transpose()).collect()
    }

    fn is_alive(pid: i32) -> bool {
        // SAFETY: signal 0 sends nothing; it only checks that the process exists.
        pid > 0
            && (unsafe { libc::kill(pid, 0) } == 0
                || std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH))
    }

    fn read_utmp() -> Result<Vec<LoginSession>, String> {
        const PATH: &str = "/var/run/utmp";
        let bytes = std::fs::read(PATH).map_err(|error| format!("cannot read {PATH}: {error}"))?;
        parse_utmp(&bytes, UtmpLayout::HOST, is_alive)
            .ok_or_else(|| format!("{PATH} is not kept on this system, or is damaged"))
    }

    pub fn read_sessions() -> Result<Vec<LoginSession>, String> {
        read_logind().or_else(|logind| read_utmp().map_err(|utmp| format!("{logind}; {utmp}")))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// Gives `text` the way libsystemd does: in memory the caller frees.
        ///
        /// # Safety
        /// `out` is a valid place for the result.
        unsafe fn give(text: &CStr, out: *mut *mut c_char) -> c_int {
            // SAFETY: `text` is NUL-terminated and `out` valid (the caller's promise).
            unsafe { *out = libc::strdup(text.as_ptr()) };
            0
        }

        unsafe extern "C" fn no_sessions(_: *mut *mut *mut c_char) -> c_int {
            0
        }
        unsafe extern "C" fn user_class(_: *const c_char, out: *mut *mut c_char) -> c_int {
            // SAFETY: `SdLogin::text` passes a valid place.
            unsafe { give(c"user", out) }
        }
        unsafe extern "C" fn active(_: *const c_char, out: *mut *mut c_char) -> c_int {
            // SAFETY: `SdLogin::text` passes a valid place.
            unsafe { give(c"active", out) }
        }
        unsafe extern "C" fn ended(_: *const c_char, _: *mut *mut c_char) -> c_int {
            -libc::ENXIO
        }
        unsafe extern "C" fn refused(_: *const c_char, _: *mut *mut c_char) -> c_int {
            -libc::EACCES
        }
        unsafe extern "C" fn root(_: *const c_char, out: *mut libc::uid_t) -> c_int {
            // SAFETY: `SdLogin::read_session` passes a valid place.
            unsafe { *out = 0 };
            0
        }
        unsafe extern "C" fn uid_refused(_: *const c_char, _: *mut libc::uid_t) -> c_int {
            -libc::EACCES
        }

        /// A library that knows one login of root and refuses everything optional.
        fn library() -> SdLogin {
            SdLogin {
                get_sessions: no_sessions,
                get_class: user_class,
                get_state: active,
                get_uid: root,
                get_tty: refused,
                get_remote_host: refused,
                get_start_time: None,
            }
        }

        #[test]
        fn given_a_session_without_its_optional_properties_when_read_then_it_is_still_a_login() {
            // GIVEN a session whose terminal and remote host cannot be read
            // WHEN it is read
            let session = library().session(c"1").expect("a readable session").expect("a login");
            // THEN the login counts, and they are empty
            assert_eq!(session.username, uid_to_name(0));
            assert_eq!((session.terminal.as_str(), session.remote_host.as_str()), ("", ""));
        }

        #[test]
        fn given_a_session_that_ended_when_read_then_it_is_left_out() {
            // GIVEN a session that ends after it was listed
            let library = SdLogin {
                get_state: ended,
                ..library()
            };
            // WHEN it is read
            // THEN it is no login, and no error
            assert_eq!(library.session(c"1"), Ok(None));
        }

        #[test]
        fn given_a_session_that_cannot_be_read_when_read_then_it_is_an_error_and_not_nobody() {
            // GIVEN a session whose class, state or user is refused
            let class = SdLogin {
                get_class: refused,
                ..library()
            };
            let state = SdLogin {
                get_state: refused,
                ..library()
            };
            let uid = SdLogin {
                get_uid: uid_refused,
                ..library()
            };
            // WHEN each is read
            // THEN each is an error
            for library in [class, state, uid] {
                assert!(library.session(c"1").is_err());
            }
        }
    }
}

// ── Windows ──────────────────────────────────────────────────────────────────

/// A Windows `FILETIME` value (100 ns steps since 1601) in Unix milliseconds;
/// 0 for a time before 1970, such as the 0 Windows gives when it has none.
pub fn filetime_to_unix_ms(filetime: i64) -> u64 {
    const UNIX_EPOCH_AS_FILETIME_MS: i64 = 11_644_473_600_000;
    u64::try_from(filetime / 10_000 - UNIX_EPOCH_AS_FILETIME_MS).unwrap_or(0)
}

#[cfg(windows)]
mod platform {
    use std::ffi::c_void;

    use windows_sys::Win32::Foundation::{ERROR_CTX_WINSTATION_NOT_FOUND, ERROR_FILE_NOT_FOUND};
    use windows_sys::Win32::System::RemoteDesktop::{
        WTS_CURRENT_SERVER_HANDLE, WTS_INFO_CLASS, WTS_SESSION_INFOW, WTSActive, WTSClientName, WTSDisconnected,
        WTSEnumerateSessionsW, WTSFreeMemory, WTSINFOW, WTSQuerySessionInformationW, WTSSessionInfo,
    };

    use super::filetime_to_unix_ms;
    use crate::metrics::LoginSession;

    /// Memory the WTS API allocated, freed when dropped.
    struct WtsMemory(*mut c_void);

    impl Drop for WtsMemory {
        fn drop(&mut self) {
            // SAFETY: the pointer came from a WTS call and is freed only here.
            unsafe { WTSFreeMemory(self.0) };
        }
    }

    /// One property of a session and its size in bytes.
    fn query(session_id: u32, class: WTS_INFO_CLASS) -> Result<(WtsMemory, usize), std::io::Error> {
        let mut buffer: *mut u16 = std::ptr::null_mut();
        let mut bytes = 0u32;
        // SAFETY: both out-pointers are valid for the call.
        let ok = unsafe {
            WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, session_id, class, &mut buffer, &mut bytes)
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        if buffer.is_null() {
            return Err(std::io::Error::other("no data"));
        }
        Ok((WtsMemory(buffer.cast()), bytes as usize))
    }

    fn wide_text(units: &[u16]) -> String {
        let end = units.iter().position(|&unit| unit == 0).unwrap_or(units.len());
        String::from_utf16_lossy(&units[..end])
    }

    /// The name of the computer a Remote Desktop session comes from; empty for the console.
    fn client_name(session_id: u32) -> String {
        let Ok((memory, bytes)) = query(session_id, WTSClientName) else {
            return String::new();
        };
        // SAFETY: Windows returned `bytes` bytes of UTF-16 text there, alive until `memory` drops.
        wide_text(unsafe { std::slice::from_raw_parts(memory.0.cast::<u16>(), bytes / 2) })
    }

    /// Whether a query failed because the session is gone.
    fn has_ended(error: &std::io::Error) -> bool {
        error
            .raw_os_error()
            .and_then(|code| u32::try_from(code).ok())
            .is_some_and(|code| code == ERROR_FILE_NOT_FOUND || code == ERROR_CTX_WINSTATION_NOT_FOUND)
    }

    /// The session, or `None` when it has no user or ended while being read.
    /// Any other failure is an error: a session that cannot be read may be a
    /// login, and leaving it out would say that it is not.
    fn session(session_id: u32) -> Result<Option<LoginSession>, String> {
        let (memory, bytes) = match query(session_id, WTSSessionInfo) {
            Ok(answer) => answer,
            Err(error) if has_ended(&error) => return Ok(None),
            Err(error) => return Err(format!("cannot read session {session_id}: {error}")),
        };
        if bytes < size_of::<WTSINFOW>() {
            return Err(format!("cannot read session {session_id}: {bytes} bytes are too few"));
        }
        // SAFETY: Windows returned a whole WTSINFOW, which is plain data, alive until `memory` drops.
        let info = unsafe { memory.0.cast::<WTSINFOW>().read_unaligned() };
        // The services session and a login screen have no user.
        let user = wide_text(&info.UserName);
        if user.is_empty() {
            return Ok(None);
        }
        let domain = wide_text(&info.Domain);
        Ok(Some(LoginSession {
            username: if domain.is_empty() {
                user
            } else {
                format!("{domain}\\{user}")
            },
            terminal: wide_text(&info.WinStationName),
            remote_host: client_name(session_id),
            login_time_ms: filetime_to_unix_ms(info.LogonTime),
        }))
    }

    pub fn read_sessions() -> Result<Vec<LoginSession>, String> {
        let mut list: *mut WTS_SESSION_INFOW = std::ptr::null_mut();
        let mut count = 0u32;
        // SAFETY: both out-pointers are valid; version 1 is the only one defined.
        if unsafe { WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &mut list, &mut count) } == 0 {
            return Err(format!(
                "WTSEnumerateSessions failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        if list.is_null() {
            return Ok(Vec::new());
        }
        let memory = WtsMemory(list.cast());
        // SAFETY: Windows returned `count` records there, alive until `memory` drops.
        let records = unsafe { std::slice::from_raw_parts(memory.0.cast::<WTS_SESSION_INFOW>(), count as usize) };
        records
            .iter()
            .filter(|record| record.State == WTSActive || record.State == WTSDisconnected)
            .filter_map(|record| session(record.SessionId).transpose())
            .collect()
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
mod platform {
    use crate::metrics::LoginSession;

    pub fn read_sessions() -> Result<Vec<LoginSession>, String> {
        Err("not supported on this system".to_string())
    }
}
