//! Static safety check for log-monitor regular expressions (port of
//! `common/log_pattern.hpp`, issue #169). The server rejects the same patterns
//! at save time; the agent refuses them again as defence in depth.

/// `None` when `pattern` is acceptable, otherwise why it is refused.
pub fn check_log_pattern(_pattern: &str) -> Option<String> {
    todo!("process and log workstream")
}
