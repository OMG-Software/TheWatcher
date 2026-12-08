//! Input validation shared by the REST API handlers: the size limits the API
//! enforces and strict parsers for ids and numeric query values (port of
//! `server/api_validation.hpp`).

use thewatcher::limits::{COLLECTION_INTERVAL_RANGE, HEARTBEAT_INTERVAL_RANGE, PROCESS_LIMIT_RANGE};

/// Input the client got wrong (answered 400 with its message), as opposed to
/// a storage or runtime fault (answered 500 with a generic message).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct ValidationError(pub String);

/// Maximum sizes, in bytes for text. Every handler uses these so the same kind
/// of value is limited the same way on every endpoint.
pub mod limits {
    use super::*;

    pub const AGENT_ID_BYTES: usize = 128;
    /// Group, user and view names, indicator names.
    pub const NAME_BYTES: usize = 64;
    pub const USERNAME_BYTES: usize = 64;
    pub const PASSWORD_BYTES: usize = 256;
    /// Maintenance and silence reasons.
    pub const REASON_BYTES: usize = 1024;
    /// Alert notes, runbook notes, agent description.
    pub const NOTE_BYTES: usize = 4096;
    pub const URL_BYTES: usize = 2048;
    /// Agent runbook text.
    pub const MARKDOWN_BYTES: usize = 65536;

    /// Bulk alert ids, view agents, group ids.
    pub const MAX_IDS_PER_REQUEST: usize = 1000;
    pub const MAX_GROUP_IDS: usize = 256;
    /// Disks, networks, processes, logs.
    pub const MAX_COLLECTOR_ENTRIES: usize = 64;

    // The agent rejects values outside these ranges (issue #88), so the API
    // must not accept a wider one: both sides read the same constants.
    pub const MIN_INTERVAL_SECONDS: i32 = COLLECTION_INTERVAL_RANGE.min;
    pub const MAX_INTERVAL_SECONDS: i32 = COLLECTION_INTERVAL_RANGE.max;
    pub const MIN_HEARTBEAT_SECONDS: i32 = HEARTBEAT_INTERVAL_RANGE.min;
    pub const MAX_HEARTBEAT_SECONDS: i32 = HEARTBEAT_INTERVAL_RANGE.max;
    pub const MIN_PROCESS_LIMIT: i32 = PROCESS_LIMIT_RANGE.min;
    pub const MAX_PROCESS_LIMIT: i32 = PROCESS_LIMIT_RANGE.max;
    /// `*_readings` in a collector config.
    pub const MAX_READINGS: i32 = 1000;
    /// `expected_count` of a watched process.
    pub const MAX_EXPECTED_PROCESSES: i32 = 10000;

    /// Unix epoch milliseconds are accepted up to the year 2100: this rejects
    /// values that are obviously seconds-by-mistake overflows or garbage.
    pub const MAX_TIMESTAMP_MS: i64 = 4_102_444_800_000;

    // Paging for list endpoints.
    pub const DEFAULT_PAGE_SIZE: i32 = 1000;
    pub const MAX_PAGE_SIZE: i32 = 1000;
    pub const DEFAULT_HISTORY_LIMIT: i32 = 100;
    pub const MAX_METRICS_LIMIT: i32 = 1000;
    pub const MAX_HISTORY_LIMIT: i32 = 200;
    pub const MAX_LOG_MATCH_LIMIT: i32 = 1000;
    pub const MAX_UPTIME_DAYS: i32 = 90;
}

fn all_digits(text: &str) -> bool {
    text.bytes().all(|b| b.is_ascii_digit())
}

/// Parses a database id taken from a URL path or a JSON body: plain decimal
/// digits only (no sign, spaces, "0x", or trailing text), greater than zero
/// and within i64. Returns `None` for anything else.
pub fn parse_id(text: &str) -> Option<i64> {
    if text.is_empty() || text.len() > 19 || !all_digits(text) {
        return None;
    }
    text.parse::<i64>().ok().filter(|value| *value > 0)
}

/// Parses a non-negative decimal integer that fits i64 (plain digits only): a
/// millisecond timestamp such as an alert cursor's created_at.
pub fn parse_non_negative_int64(text: &str) -> Option<i64> {
    if text.is_empty() || text.len() > 19 || !all_digits(text) {
        return None;
    }
    text.parse::<i64>().ok()
}

/// Parses an optionally signed decimal integer in [min, max], as
/// `std::from_chars` does: a leading '-' is allowed, a '+' is not. Returns
/// `None` when it is not a number or is out of range (callers answer 400
/// rather than silently clamping bad input).
pub fn parse_int(text: &str, min: i32, max: i32) -> Option<i32> {
    if text.is_empty() || text.starts_with('+') {
        return None;
    }
    text.parse::<i32>().ok().filter(|value| (min..=max).contains(value))
}

/// Parses a positive decimal integer for a query limit and saturates it at
/// `max`: a value too large for any integer type is `max`, not an error.
/// Returns `None` for empty text, zero, signs, leading zeros or any non-digit.
pub fn parse_positive_saturating(text: &str, max: i32) -> Option<i32> {
    if text.is_empty() || text.starts_with('0') || !all_digits(text) {
        return None;
    }
    let mut value: i64 = 0;
    for digit in text.bytes() {
        // Stop growing once past max; the rest of the digits are still validated.
        if value <= i64::from(max) {
            value = value * 10 + i64::from(digit - b'0');
        }
    }
    Some(if value > i64::from(max) { max } else { value as i32 })
}

/// An error message when `value` is longer than `max_bytes` (or empty while
/// `required`), otherwise `None`. `field` names the JSON field in the message.
pub fn check_text(field: &str, value: &str, max_bytes: usize, required: bool) -> Option<String> {
    if required && value.is_empty() {
        return Some(format!("{field} is required"));
    }
    if value.len() > max_bytes {
        return Some(format!("{field} must be {max_bytes} bytes or fewer"));
    }
    None
}

/// An error message when `value` is outside [min, max], otherwise `None`.
pub fn check_range(field: &str, value: i64, min: i64, max: i64) -> Option<String> {
    if value < min || value > max {
        return Some(format!("{field} must be between {min} and {max}"));
    }
    None
}

/// An error message when `count` is above `max_count`, otherwise `None`.
pub fn check_count(field: &str, count: usize, max_count: usize) -> Option<String> {
    if count > max_count {
        return Some(format!("{field} must have {max_count} entries or fewer"));
    }
    None
}

/// Turns a `check_*` message into a [`ValidationError`].
pub fn require_valid(error: Option<String>) -> Result<(), ValidationError> {
    match error {
        Some(message) => Err(ValidationError(message)),
        None => Ok(()),
    }
}
