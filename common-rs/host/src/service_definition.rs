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

/// `path` made absolute against the current directory, as `--install-service`
/// stores a `--config` path: the service starts in the system directory, where
/// a relative path would name another file. An empty path stays empty, and a
/// path that cannot be made absolute is left as given.
pub fn absolute_path_argument(path: &str) -> String {
    if path.is_empty() {
        return String::new();
    }
    std::path::absolute(path).map_or_else(|_| path.to_string(), |absolute| absolute.to_string_lossy().into_owned())
}

/// Joins the arguments into one command line, each quoted.
pub fn build_service_command_line<S: AsRef<str>>(args: &[S]) -> String {
    args.iter()
        .map(|arg| quote_windows_argument(arg.as_ref()))
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::absolute_path_argument;

    #[test]
    fn given_a_relative_path_when_made_absolute_then_it_is_joined_to_the_current_directory() {
        // GIVEN a relative config path
        // WHEN it is made absolute
        let absolute = absolute_path_argument("TheWatcherServer.conf");
        // THEN it names the same file from the current directory
        let expected = std::env::current_dir()
            .expect("current dir")
            .join("TheWatcherServer.conf");
        assert_eq!(std::path::Path::new(&absolute), expected);
    }

    #[test]
    fn given_an_absolute_or_empty_path_when_made_absolute_then_it_is_unchanged() {
        // GIVEN a path that is already absolute on this platform, and an empty one
        let absolute = std::env::current_dir().expect("current dir").join("a.conf");
        let absolute = absolute.to_string_lossy();
        // WHEN each is made absolute
        // THEN neither changes
        assert_eq!(absolute_path_argument(&absolute), absolute);
        assert_eq!(absolute_path_argument(""), "");
    }
}
