//! What a journal or Event Log monitor may name as its `target` (a systemd
//! unit or a Windows Event Log channel). The server refuses other names when
//! the config is saved and the agent refuses them again, so both apply the
//! same rules, as with [`crate::log_pattern`].

use crate::collector_config::LogSource;

/// The longest unit name systemd accepts (`UNIT_NAME_MAX` is 256 with the NUL).
pub const MAX_JOURNAL_UNIT_LEN: usize = 255;

/// The longest Event Log channel name (`MAX_PATH` less the NUL).
pub const MAX_EVENT_CHANNEL_LEN: usize = 255;

/// The unit types systemd knows; a name ending in `.` and one of these is
/// taken as given, and any other name gets `.service` appended.
const UNIT_TYPES: [&str; 11] = [
    "service",
    "socket",
    "device",
    "mount",
    "automount",
    "swap",
    "target",
    "path",
    "timer",
    "slice",
    "scope",
];

/// Characters systemd allows in a unit name (`unit_name_is_valid`), plus `@`
/// for template instances.
fn is_unit_name_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b':' | b'-' | b'_' | b'.' | b'\\' | b'@')
}

/// Characters no Event Log channel name contains. Refusing them keeps a
/// channel name from reading as a file path or a query.
fn is_refused_channel_char(c: char) -> bool {
    c.is_control() || matches!(c, '\\' | '*' | '?' | '"' | '<' | '>' | '|')
}

/// Why `target` cannot be the target of a `source` monitor, or `None` when it
/// can. A file monitor has no target (its file is its `path`), so any target
/// is refused for one.
pub fn check_log_target(source: LogSource, target: &str) -> Option<&'static str> {
    match source {
        LogSource::File => (!target.is_empty()).then_some("a file monitor names its file in path, not target"),
        LogSource::Journal => {
            if target.is_empty() {
                Some("a journal monitor needs a unit name")
            } else if target.len() + missing_type_len(target) > MAX_JOURNAL_UNIT_LEN {
                // The name systemd sees is the completed one (`journal_unit_name`).
                Some("the unit name, with .service added when it has no type, is longer than 255 characters")
            } else if !target.bytes().all(is_unit_name_byte) {
                Some("a unit name may contain only letters, digits and : - _ . \\ @")
            } else if target.starts_with('.') || target.starts_with('-') {
                Some("a unit name cannot start with . or -")
            } else {
                None
            }
        }
        LogSource::EventLog => {
            if target.is_empty() {
                Some("an Event Log monitor needs a channel name")
            } else if target.chars().count() > MAX_EVENT_CHANNEL_LEN {
                Some("the channel name is longer than 255 characters")
            } else if target.chars().any(is_refused_channel_char) {
                Some("a channel name cannot contain control characters or \\ * ? \" < > |")
            } else if target.trim() != target {
                Some("a channel name cannot start or end with a space")
            } else {
                None
            }
        }
    }
}

/// The full unit name for a journal target, as `journalctl -u` reads one:
/// `nginx` is `nginx.service`, and a name that already ends in a unit type
/// (`cron.service`, `session-3.scope`) is unchanged.
pub fn journal_unit_name(target: &str) -> String {
    if missing_type_len(target) == 0 {
        target.to_string()
    } else {
        format!("{target}{SERVICE_SUFFIX}")
    }
}

/// What `journal_unit_name` appends to `target`: `.service`, unless it ends in
/// a unit type already.
const SERVICE_SUFFIX: &str = ".service";

/// The length `journal_unit_name` adds to `target`.
fn missing_type_len(target: &str) -> usize {
    let has_type = target
        .rsplit_once('.')
        .is_some_and(|(stem, suffix)| !stem.is_empty() && UNIT_TYPES.contains(&suffix));
    if has_type { 0 } else { SERVICE_SUFFIX.len() }
}

/// True when two Event Log channel names name the same channel: Windows
/// compares them without regard to case.
pub fn same_event_channel(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn given_journal_unit_names_when_checked_then_only_valid_ones_pass() {
        // GIVEN unit names, with and without a type
        // WHEN checked
        // THEN the ones systemd accepts pass and the rest name a reason
        for good in [
            "nginx",
            "nginx.service",
            "getty@tty1.service",
            "sys-devices-pci0000:00.device",
            "a\\x2db",
        ] {
            assert_eq!(check_log_target(LogSource::Journal, good), None, "{good}");
        }
        for bad in [
            "",
            "nginx service",
            "../etc/passwd",
            "-nginx",
            ".hidden",
            "a/b",
            "ä.service",
        ] {
            assert!(check_log_target(LogSource::Journal, bad).is_some(), "{bad}");
        }
        // The limit is on the completed name: a bare name gets ".service" (8 more).
        let typed = format!("{}.service", "a".repeat(247));
        assert_eq!(typed.len(), 255);
        assert_eq!(check_log_target(LogSource::Journal, &typed), None);
        assert!(check_log_target(LogSource::Journal, &format!("a{typed}")).is_some());
        assert_eq!(check_log_target(LogSource::Journal, &"a".repeat(247)), None);
        assert!(check_log_target(LogSource::Journal, &"a".repeat(248)).is_some());
        assert!(check_log_target(LogSource::Journal, &"a".repeat(255)).is_some());
    }

    #[test]
    fn given_event_log_channel_names_when_checked_then_only_valid_ones_pass() {
        // GIVEN channel names as Event Viewer lists them, and some that are not
        // WHEN checked
        // THEN real channel names pass and file paths, wildcards and controls do not
        for good in [
            "System",
            "Application",
            "Windows PowerShell",
            "Microsoft-Windows-Sysmon/Operational",
        ] {
            assert_eq!(check_log_target(LogSource::EventLog, good), None, "{good}");
        }
        for bad in [
            "",
            "C:\\Windows\\System32\\winevt\\Logs\\System.evtx",
            "*",
            "Sys?",
            "a\nb",
            " System",
            "System ",
        ] {
            assert!(check_log_target(LogSource::EventLog, bad).is_some(), "{bad:?}");
        }
    }

    #[test]
    fn given_a_file_monitor_when_its_target_is_checked_then_only_an_empty_target_passes() {
        // GIVEN a file monitor
        // WHEN / THEN it may not name a target
        assert_eq!(check_log_target(LogSource::File, ""), None);
        assert!(check_log_target(LogSource::File, "System").is_some());
    }

    #[test]
    fn given_unit_names_with_and_without_a_type_when_completed_then_a_missing_type_becomes_service() {
        // GIVEN unit names
        // WHEN completed as journalctl -u completes them
        // THEN a bare name or an unknown suffix gets .service and a typed name is kept
        assert_eq!(journal_unit_name("nginx"), "nginx.service");
        assert_eq!(journal_unit_name("nginx.service"), "nginx.service");
        assert_eq!(journal_unit_name("session-3.scope"), "session-3.scope");
        assert_eq!(journal_unit_name("php8.2-fpm"), "php8.2-fpm.service");
    }

    #[test]
    fn given_channel_names_that_differ_in_case_when_compared_then_they_are_the_same_channel() {
        assert!(same_event_channel(
            "Microsoft-Windows-Sysmon/Operational",
            "microsoft-windows-sysmon/operational"
        ));
        assert!(!same_event_channel("System", "Application"));
    }
}
