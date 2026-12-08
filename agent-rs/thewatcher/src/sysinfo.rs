//! Static host information sent at enrollment and in every metrics snapshot
//! (port of `get_hostname`, `get_platform_string`, `get_os_name`,
//! `get_os_version` and `get_uptime_seconds` in `agent/enrollment.cpp`).

pub fn hostname() -> String {
    todo!("system collectors workstream")
}

/// "linux" or "windows", as the C++ agent reports it.
pub fn platform_string() -> String {
    todo!("system collectors workstream")
}

pub fn os_name() -> String {
    todo!("system collectors workstream")
}

pub fn os_version() -> String {
    todo!("system collectors workstream")
}

pub fn uptime_seconds() -> f64 {
    todo!("system collectors workstream")
}
