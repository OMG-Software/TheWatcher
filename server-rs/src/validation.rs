//! Input validation shared by the REST API handlers: the size limits the API
//! enforces and strict parsers for ids and numeric query values (port of
//! `server/api_validation.hpp`).

use thewatcher::limits::{COLLECTION_INTERVAL_RANGE, HEARTBEAT_INTERVAL_RANGE, PROCESS_LIMIT_RANGE};

use crate::store::DEFAULT_ADMIN_PASSWORD;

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
    /// Tenant and view names.
    pub const NAME_BYTES: usize = 64;
    /// Indicator names in silences and runbooks: a kind with its qualifier,
    /// such as a disk's mount path, which can be longer than a name.
    pub const INDICATOR_BYTES: usize = 256;
    /// A login is an email address: at most 254 bytes, the longest path a
    /// mail server accepts (RFC 5321) less its angle brackets (ADR-0020).
    pub const LOGIN_BYTES: usize = 254;
    pub const PASSWORD_BYTES: usize = 256;
    /// The fewest characters (not bytes) a new password may have.
    pub const MIN_PASSWORD_CHARS: usize = 15;
    /// Maintenance and silence reasons.
    pub const REASON_BYTES: usize = 1024;
    /// Alert notes, runbook notes, agent description.
    pub const NOTE_BYTES: usize = 4096;
    pub const URL_BYTES: usize = 2048;
    /// Agent runbook text.
    pub const MARKDOWN_BYTES: usize = 65536;

    /// Bulk alert ids, view agents.
    pub const MAX_IDS_PER_REQUEST: usize = 1000;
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
    /// The user limits of the login monitor.
    pub const MAX_LOGIN_USERS: i32 = 10000;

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
    /// Points per series of a metric history, and the longest window it may
    /// cover: a day more than the longest metrics retention.
    pub const DEFAULT_SERIES_POINTS: i32 = 300;
    pub const MAX_SERIES_POINTS: i32 = 1000;
    pub const MAX_SERIES_WINDOW_MS: i64 = 366 * 86_400_000;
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

/// An error message when `value` is longer than `max_bytes`, empty while
/// `required`, or contains a NUL byte, otherwise `None`. `field` names the
/// JSON field in the message. A NUL is refused because PostgreSQL cannot
/// store it (the request would fail with a 500) while SQLite would keep it.
pub fn check_text(field: &str, value: &str, max_bytes: usize, required: bool) -> Option<String> {
    check_length(field, value, max_bytes, required).or_else(|| check_no_nul(field, value))
}

/// As [`check_text`] without the NUL rule, for text that is never stored as
/// text: a password is only hashed, so any byte may be part of it.
pub fn check_length(field: &str, value: &str, max_bytes: usize, required: bool) -> Option<String> {
    if required && value.is_empty() {
        return Some(format!("{field} is required"));
    }
    if value.len() > max_bytes {
        return Some(format!("{field} must be {max_bytes} bytes or fewer"));
    }
    None
}

/// An error message when `password` cannot be chosen as a new password:
/// missing, over [`limits::PASSWORD_BYTES`], the published default, or fewer
/// than [`limits::MIN_PASSWORD_CHARS`] characters. Characters are counted, not
/// bytes, so a password in a script whose letters take two or three bytes
/// needs as many letters as any other. Whether it differs from the password it
/// replaces is for the caller, which knows that one. A stored password is
/// never checked against these rules: one set before them still signs in.
pub fn check_new_password(field: &str, password: &str) -> Option<String> {
    check_length(field, password, limits::PASSWORD_BYTES, true)
        .or_else(|| (password == DEFAULT_ADMIN_PASSWORD).then(|| format!("{field} must not be the default password")))
        .or_else(|| {
            (password.chars().count() < limits::MIN_PASSWORD_CHARS)
                .then(|| format!("{field} must be at least {} characters", limits::MIN_PASSWORD_CHARS))
        })
}

/// An error message when `login` is not an email address a user can sign in
/// with (ADR-0020): at most [`limits::LOGIN_BYTES`], exactly one `@` with
/// something on each side, and no whitespace or control characters. Nothing
/// more is asked: the server cannot send mail, so it never confirms an address,
/// and a stricter shape would only refuse real ones. The built-in admin's
/// login, `thewatcher`, is not an address and is never created through here.
pub fn check_login(field: &str, login: &str) -> Option<String> {
    if let Some(error) = check_length(field, login, limits::LOGIN_BYTES, true) {
        return Some(error);
    }
    if login.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Some(format!("{field} must not contain spaces or control characters"));
    }
    let mut parts = login.split('@');
    let (Some(local), Some(domain), None) = (parts.next(), parts.next(), parts.next()) else {
        return Some(format!("{field} must be an email address"));
    };
    if local.is_empty() || domain.is_empty() {
        return Some(format!("{field} must be an email address"));
    }
    None
}

/// An error message when `name` cannot name a tenant: empty, over
/// [`limits::NAME_BYTES`], with spaces at either end, or holding a control
/// character. Two tenants that look alike in a list would be easy to confuse,
/// so a name is shown as it is stored and must be unique as it is.
pub fn check_tenant_name(field: &str, name: &str) -> Option<String> {
    if let Some(error) = check_length(field, name, limits::NAME_BYTES, true) {
        return Some(error);
    }
    if name.trim() != name || name.trim().is_empty() {
        return Some(format!("{field} must not begin or end with spaces"));
    }
    if name.chars().any(char::is_control) {
        return Some(format!("{field} must not contain control characters"));
    }
    None
}

/// An error message when `value` contains a NUL byte, otherwise `None`.
pub fn check_no_nul(field: &str, value: &str) -> Option<String> {
    value
        .contains('\0')
        .then(|| format!("{field} must not contain NUL characters"))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn given_tenant_names_when_checked_then_only_trimmed_printable_short_names_pass() {
        // GIVEN tenant names, valid and not
        // WHEN each is checked
        // THEN plain names up to 64 bytes pass, and empty, padded, long or control-bearing ones fail
        assert_eq!(check_tenant_name("name", "Acme Ltd"), None);
        assert_eq!(check_tenant_name("name", &"x".repeat(64)), None);
        assert_eq!(check_tenant_name("name", "Zürich Ops"), None);
        let long = "x".repeat(65);
        for bad in [
            "",
            "   ",
            " Acme",
            "Acme ",
            long.as_str(),
            "Ac\u{0}me",
            "Ac\nme",
            "Ac\tme",
            "Ac\u{7f}me",
        ] {
            assert!(check_tenant_name("name", bad).is_some(), "{bad:?}");
        }
    }

    #[test]
    fn given_well_formed_ids_when_parsed_then_they_parse() {
        // GIVEN well formed ids
        // WHEN parsed
        // THEN they parse
        assert_eq!(parse_id("1"), Some(1));
        assert_eq!(parse_id("42"), Some(42));
        assert_eq!(parse_id("9223372036854775807"), Some(i64::MAX));
    }

    #[test]
    fn given_malformed_ids_when_parsed_then_none_of_them_parses() {
        // GIVEN malformed ids
        // WHEN parsed
        // THEN none of them parses
        for bad in [
            "",
            "abc",
            "12abc",
            "-1",
            "+1",
            "0",
            " 1",
            "1 ",
            "0x10",
            "1.5",
            "99999999999999999999",
            "9223372036854775808",
        ] {
            assert_eq!(parse_id(bad), None, "input: {bad:?}");
        }
    }

    #[test]
    fn given_a_1_to_1000_range_when_numbers_are_parsed_then_in_range_ones_parse() {
        // GIVEN a 1-1000 range
        // WHEN in-range numbers are parsed
        // THEN they parse
        assert_eq!(parse_int("1", 1, 1000), Some(1));
        assert_eq!(parse_int("1000", 1, 1000), Some(1000));
    }

    #[test]
    fn given_a_1_to_1000_range_when_other_text_is_parsed_then_everything_else_is_rejected() {
        // GIVEN a 1-1000 range
        // WHEN out-of-range, malformed and overflowing text is parsed
        // THEN everything else is rejected
        for bad in ["0", "1001", "abc", "", "5x", "99999999999", "+5", "-", " 5"] {
            assert_eq!(parse_int(bad, 1, 1000), None, "input: {bad:?}");
        }
    }

    #[test]
    fn given_a_range_with_negative_bounds_when_a_signed_number_is_parsed_then_the_minus_sign_is_accepted() {
        // GIVEN a range that includes negative numbers
        // WHEN signed numbers are parsed
        // THEN a leading '-' is allowed (as std::from_chars does) and a '+' is not
        assert_eq!(parse_int("-5", -10, 10), Some(-5));
        assert_eq!(parse_int("-11", -10, 10), None);
        assert_eq!(parse_int("+5", -10, 10), None);
    }

    #[test]
    fn given_plain_decimal_digits_that_fit_int64_when_parsed_as_non_negative_then_they_parse() {
        // GIVEN well formed non-negative values
        // WHEN parsed
        // THEN only plain non-negative decimals parse
        assert_eq!(parse_non_negative_int64("0"), Some(0));
        assert_eq!(parse_non_negative_int64("1790000000000"), Some(1_790_000_000_000));
        assert_eq!(parse_non_negative_int64("9223372036854775807"), Some(i64::MAX));
    }

    #[test]
    fn given_malformed_values_when_parsed_as_non_negative_then_none_of_them_parses() {
        // GIVEN malformed values
        // WHEN parsed
        // THEN none of them parses
        for bad in [
            "",
            "-1",
            "+1",
            " 1",
            "1 ",
            "1x",
            "0x1",
            "1.5",
            "9223372036854775808",
            "99999999999999999999",
        ] {
            assert_eq!(parse_non_negative_int64(bad), None, "input: {bad:?}");
        }
    }

    #[test]
    fn given_huge_positive_query_limits_when_parsed_then_they_saturate_at_the_route_maximum() {
        // GIVEN limits above the route maximum, including ones too large for any integer type
        // WHEN parsed
        // THEN they clamp instead of failing
        assert_eq!(
            parse_positive_saturating("2147483648", limits::MAX_PAGE_SIZE),
            Some(1000)
        );
        assert_eq!(
            parse_positive_saturating("99999999999999999999999", limits::MAX_PAGE_SIZE),
            Some(1000)
        );
        assert_eq!(parse_positive_saturating("1001", 1000), Some(1000));
        assert_eq!(parse_positive_saturating("1000", 1000), Some(1000));
        assert_eq!(parse_positive_saturating("17", 1000), Some(17));
    }

    #[test]
    fn given_zero_negative_and_malformed_query_limits_when_parsed_then_they_are_rejected() {
        // GIVEN zero, leading zeros, a sign, text, an empty value and text after a huge number
        // WHEN parsed
        // THEN they are rejected (the caller answers 400)
        for bad in ["0", "00", "-1", "+1", "abc", "", "12a", "99999999999999999999999x"] {
            assert_eq!(parse_positive_saturating(bad, 1000), None, "input: {bad:?}");
        }
    }

    #[test]
    fn given_text_limits_when_checked_then_required_and_oversized_values_get_the_cpp_messages() {
        // GIVEN a required field and a field with a byte limit
        // WHEN checked
        // THEN the messages are the C++ ones
        assert_eq!(check_text("name", "", 64, true), Some("name is required".to_string()));
        assert_eq!(check_text("name", "", 64, false), None);
        assert_eq!(check_text("name", &"n".repeat(64), 64, true), None);
        assert_eq!(
            check_text("name", &"n".repeat(65), 64, false),
            Some("name must be 64 bytes or fewer".to_string())
        );
        // The limit counts bytes, not characters.
        assert_eq!(
            check_text("reason", &"\u{e9}".repeat(513), limits::REASON_BYTES, false),
            Some("reason must be 1024 bytes or fewer".to_string())
        );
    }

    #[test]
    fn given_a_range_when_a_value_is_checked_then_outside_values_get_the_cpp_message() {
        // GIVEN a range
        // WHEN values are checked
        // THEN outside values name the field and the bounds
        assert_eq!(check_range("limit", 5, 1, 10), None);
        assert_eq!(check_range("limit", 1, 1, 10), None);
        assert_eq!(check_range("limit", 10, 1, 10), None);
        assert_eq!(
            check_range("limit", 11, 1, 10),
            Some("limit must be between 1 and 10".to_string())
        );
        assert_eq!(
            check_range("limit", 0, 1, 10),
            Some("limit must be between 1 and 10".to_string())
        );
    }

    #[test]
    fn given_a_count_limit_when_a_count_is_checked_then_only_more_entries_than_allowed_fail() {
        // GIVEN a limit on the entries of a list
        // WHEN counts are checked
        // THEN only a count above the limit fails
        assert_eq!(check_count("ids", 256, 256), None);
        assert_eq!(
            check_count("ids", 257, 256),
            Some("ids must have 256 entries or fewer".to_string())
        );
    }

    #[test]
    fn given_check_results_when_made_into_errors_then_a_message_becomes_a_validation_error() {
        // GIVEN a message and no message
        // WHEN turned into results
        // THEN a message is the error text and none is ok
        assert_eq!(require_valid(None), Ok(()));
        assert_eq!(
            require_valid(Some("bad".to_string())),
            Err(ValidationError("bad".to_string()))
        );
        assert_eq!(ValidationError("bad".to_string()).to_string(), "bad");
    }

    #[test]
    fn given_the_limits_when_read_then_they_match_the_cpp_constants() {
        // GIVEN the shared limits
        // WHEN read
        // THEN they are the values of api_validation.hpp
        assert_eq!(limits::AGENT_ID_BYTES, 128);
        assert_eq!(limits::NAME_BYTES, 64);
        assert_eq!(limits::LOGIN_BYTES, 254);
        assert_eq!(limits::PASSWORD_BYTES, 256);
        assert_eq!(limits::REASON_BYTES, 1024);
        assert_eq!(limits::NOTE_BYTES, 4096);
        assert_eq!(limits::URL_BYTES, 2048);
        assert_eq!(limits::MARKDOWN_BYTES, 65536);
        assert_eq!(limits::MAX_IDS_PER_REQUEST, 1000);
        assert_eq!(limits::MAX_COLLECTOR_ENTRIES, 64);
        assert_eq!(limits::MAX_READINGS, 1000);
        assert_eq!(limits::MAX_EXPECTED_PROCESSES, 10000);
        assert_eq!(limits::MAX_TIMESTAMP_MS, 4_102_444_800_000);
        assert_eq!(limits::DEFAULT_PAGE_SIZE, 1000);
        assert_eq!(limits::MAX_PAGE_SIZE, 1000);
        assert_eq!(limits::DEFAULT_HISTORY_LIMIT, 100);
        assert_eq!(limits::MAX_METRICS_LIMIT, 1000);
        assert_eq!(limits::MAX_HISTORY_LIMIT, 200);
        assert_eq!(limits::MAX_LOG_MATCH_LIMIT, 1000);
        assert_eq!(limits::MAX_UPTIME_DAYS, 90);
    }

    #[test]
    fn given_the_agent_ranges_when_the_api_limits_are_read_then_both_sides_use_the_same_constants() {
        // GIVEN the ranges the agent enforces (issue #88)
        // WHEN the API limits are read
        // THEN they are those ranges
        assert_eq!(limits::MIN_INTERVAL_SECONDS, COLLECTION_INTERVAL_RANGE.min);
        assert_eq!(limits::MAX_INTERVAL_SECONDS, COLLECTION_INTERVAL_RANGE.max);
        assert_eq!(limits::MIN_HEARTBEAT_SECONDS, HEARTBEAT_INTERVAL_RANGE.min);
        assert_eq!(limits::MAX_HEARTBEAT_SECONDS, HEARTBEAT_INTERVAL_RANGE.max);
        assert_eq!(limits::MIN_PROCESS_LIMIT, PROCESS_LIMIT_RANGE.min);
        assert_eq!(limits::MAX_PROCESS_LIMIT, PROCESS_LIMIT_RANGE.max);
    }

    #[test]
    fn given_text_with_a_nul_byte_when_checked_then_it_is_refused_naming_the_field() {
        // GIVEN text that is short enough but carries a NUL byte
        // WHEN it is checked
        let error = check_text("reason", "before\u{0}after", 1024, false);
        // THEN it is refused: PostgreSQL cannot store it and SQLite would keep it
        assert_eq!(error.as_deref(), Some("reason must not contain NUL characters"));
    }

    #[test]
    fn given_email_addresses_when_checked_as_logins_then_they_are_accepted() {
        // GIVEN ordinary addresses, capitals, a + tag and a non-ASCII local part
        // WHEN checked as logins
        // THEN none is refused
        for login in [
            "a@b.c",
            "Bob@Example.COM",
            "bob+ops@example.com",
            "éva@example.org",
            "x@localhost",
        ] {
            assert_eq!(check_login("login", login), None, "{login}");
        }
    }

    #[test]
    fn given_text_that_is_not_an_address_when_checked_as_a_login_then_it_is_refused() {
        // GIVEN text that is not an email address, including the built-in admin's name
        // WHEN checked as a login
        // THEN each is refused with a message naming the field
        for login in [
            "",
            "thewatcher",
            "a@",
            "@b",
            "a@@b",
            "a@b@c",
            "a b@c",
            "a@b\tc",
            "a@b\u{0}c",
        ] {
            let error = check_login("login", login);
            assert!(
                error.as_deref().is_some_and(|message| message.starts_with("login ")),
                "{login:?}: {error:?}"
            );
        }
    }

    #[test]
    fn given_an_address_at_the_length_limit_when_checked_then_one_byte_more_is_refused() {
        // GIVEN an address of exactly LOGIN_BYTES and one a byte longer
        // WHEN checked
        // THEN the first is accepted and the second refused
        let at_limit = format!("{}@example.com", "a".repeat(limits::LOGIN_BYTES - "@example.com".len()));
        assert_eq!(at_limit.len(), limits::LOGIN_BYTES);
        assert_eq!(check_login("login", &at_limit), None);
        assert_eq!(
            check_login("login", &format!("a{at_limit}")),
            Some(format!("login must be {} bytes or fewer", limits::LOGIN_BYTES))
        );
    }
}
