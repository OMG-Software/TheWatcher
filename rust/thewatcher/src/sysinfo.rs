//! Static host information sent at enrollment and in every metrics snapshot
//! (port of `get_hostname`, `get_platform_string`, `get_os_name`,
//! `get_os_version` and `get_uptime_seconds` in `agent/enrollment.cpp`).
//!
//! The values are deliberately identical to what the C++ agent reports, so
//! the server and dashboard see the same strings from either agent.

/// The machine's host name, or "unknown" when the OS cannot say.
pub fn hostname() -> String {
    read_hostname().unwrap_or_else(|| "unknown".to_owned())
}

#[cfg(unix)]
fn read_hostname() -> Option<String> {
    let mut buffer = [0u8; 256];
    // SAFETY: `buffer` is valid for writes of `buffer.len()` bytes for the whole call.
    let rc = unsafe { libc::gethostname(buffer.as_mut_ptr().cast(), buffer.len()) };
    if rc != 0 {
        return None;
    }
    // A name that fills the buffer is not NUL-terminated, so stop at the buffer's end too.
    let end = buffer.iter().position(|&byte| byte == 0).unwrap_or(buffer.len());
    Some(String::from_utf8_lossy(&buffer[..end]).into_owned())
}

#[cfg(windows)]
fn read_hostname() -> Option<String> {
    use windows_sys::Win32::System::WindowsProgramming::GetComputerNameW;

    let mut buffer = [0u16; 256];
    let mut size = buffer.len() as u32;
    // SAFETY: `buffer` is valid for writes of `size` UTF-16 units and `size` is a valid in/out pointer.
    let ok = unsafe { GetComputerNameW(buffer.as_mut_ptr(), &mut size) };
    if ok == 0 {
        return None;
    }
    // On success `size` is the length without the terminator.
    Some(String::from_utf16_lossy(&buffer[..(size as usize).min(buffer.len())]))
}

/// "linux" or "windows", as the C++ agent reports it.
pub fn platform_string() -> String {
    if cfg!(target_os = "linux") {
        "linux".to_owned()
    } else if cfg!(windows) {
        "windows".to_owned()
    } else {
        "unknown".to_owned()
    }
}

/// `PRETTY_NAME` from `/etc/os-release` on Linux (fallback "Linux"); "Windows" on Windows.
pub fn os_name() -> String {
    #[cfg(windows)]
    {
        "Windows".to_owned()
    }
    #[cfg(not(windows))]
    {
        read_text("/etc/os-release")
            .and_then(|text| parse_os_release_pretty_name(&text))
            .unwrap_or_else(|| "Linux".to_owned())
    }
}

/// The kernel release (`uname -r`) on Linux; the C++ agent reports the fixed string "Windows NT" on Windows.
pub fn os_version() -> String {
    #[cfg(windows)]
    {
        "Windows NT".to_owned()
    }
    #[cfg(not(windows))]
    {
        kernel_release()
    }
}

#[cfg(not(windows))]
fn kernel_release() -> String {
    // SAFETY: `utsname` is plain data made of char arrays, for which all-zero bytes are a valid value.
    let mut info: libc::utsname = unsafe { std::mem::zeroed() };
    // SAFETY: `info` is a valid, writable `utsname`.
    if unsafe { libc::uname(&mut info) } != 0 {
        return String::new();
    }
    // SAFETY: on success `release` holds a NUL-terminated string inside `info`, which outlives the borrow.
    let release = unsafe { std::ffi::CStr::from_ptr(info.release.as_ptr()) };
    release.to_string_lossy().into_owned()
}

/// Seconds since boot: `/proc/uptime` on Linux, `GetTickCount64` on Windows; 0 when unavailable.
pub fn uptime_seconds() -> f64 {
    #[cfg(windows)]
    {
        // SAFETY: GetTickCount64 takes no arguments and has no preconditions.
        let milliseconds = unsafe { windows_sys::Win32::System::SystemInformation::GetTickCount64() };
        milliseconds as f64 / 1000.0
    }
    #[cfg(not(windows))]
    {
        read_text("/proc/uptime").map_or(0.0, |text| parse_uptime_seconds(&text))
    }
}

/// Reads a text file, replacing invalid UTF-8; `None` when it cannot be read.
#[cfg(not(windows))]
fn read_text(path: &str) -> Option<String> {
    std::fs::read(path)
        .ok()
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
}

/// The `PRETTY_NAME` value of `/etc/os-release` text, with one pair of surrounding quotes removed.
pub fn parse_os_release_pretty_name(text: &str) -> Option<String> {
    let value = text.lines().find_map(|line| line.strip_prefix("PRETTY_NAME="))?;
    let value = value.strip_prefix('"').unwrap_or(value);
    let value = value.strip_suffix('"').unwrap_or(value);
    Some(value.to_owned())
}

/// The first number of `/proc/uptime` text; 0 when it is missing or not a number.
pub fn parse_uptime_seconds(text: &str) -> f64 {
    text.split_whitespace()
        .next()
        .and_then(|field| field.parse().ok())
        .unwrap_or(0.0)
}
