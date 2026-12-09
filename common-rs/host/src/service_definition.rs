//! What `--install-service` registers with the Windows Service Control
//! Manager, as plain data, and the command-line quoting of
//! `common/windows_service.cpp`.
//!
//! Nothing here touches the SCM, so it builds and is tested on every platform;
//! `service.rs` (Windows only) turns a [`ServiceDefinition`] into a real
//! service. Each binary builds its own definition (display name, forwarded
//! options) from these types.
//!
//! Recovery is not part of the definition: neither binary registers failure
//! actions, and the Windows installers set them with `sc.exe failure ...
//! restart` and the failure flag (ADR-0004), so the SCM restarts a service only
//! after a non-zero exit.

/// When the SCM starts the service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartType {
    /// At boot (`SERVICE_AUTO_START`).
    Automatic,
    /// Only when asked (`SERVICE_DEMAND_START`).
    OnDemand,
}

/// A service as `--install-service` registers it: its own process
/// (`SERVICE_WIN32_OWN_PROCESS`) with normal error control (`SERVICE_ERROR_NORMAL`),
/// no dependencies and no load-order group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceDefinition {
    /// The service name, which `--service-name` sets.
    pub name: String,
    pub display_name: String,
    pub description: String,
    pub start_type: StartType,
    /// The account the service runs as; `None` is LocalSystem.
    pub account: Option<String>,
    /// The full path of the executable.
    pub executable_path: String,
    /// The arguments the SCM passes to the executable, `--service` first.
    pub arguments: Vec<String>,
}

impl ServiceDefinition {
    /// The command line the SCM runs: the executable and every argument,
    /// each quoted the way `CommandLineToArgvW` splits it back.
    pub fn command_line(&self) -> String {
        let mut parts = vec![self.executable_path.clone()];
        parts.extend(self.arguments.iter().cloned());
        build_service_command_line(&parts)
    }
}

/// Quotes one argument so `CommandLineToArgvW` and the MSVC CRT split it back
/// to the original value. Backslashes are literal unless they precede a double
/// quote, so a run of backslashes before a quote (or before the closing quote)
/// is doubled and the quote itself is escaped (issue #161).
pub fn quote_windows_argument(value: &str) -> String {
    let mut quoted = String::from("\"");
    let mut backslashes = 0;
    for ch in value.chars() {
        if ch == '\\' {
            backslashes += 1;
            continue;
        }
        if ch == '"' {
            quoted.push_str(&"\\".repeat(backslashes * 2 + 1));
        } else {
            quoted.push_str(&"\\".repeat(backslashes));
        }
        backslashes = 0;
        quoted.push(ch);
    }
    // Trailing backslashes would escape the closing quote, so double them.
    quoted.push_str(&"\\".repeat(backslashes * 2));
    quoted.push('"');
    quoted
}

/// Joins the arguments into one command line, each quoted.
pub fn build_service_command_line<S: AsRef<str>>(args: &[S]) -> String {
    args.iter()
        .map(|arg| quote_windows_argument(arg.as_ref()))
        .collect::<Vec<_>>()
        .join(" ")
}
