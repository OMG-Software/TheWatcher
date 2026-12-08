//! Valid ranges for the agent runtime settings (port of
//! `common/agent_limits.hpp`). The server's REST API checks the same ranges, so
//! the agent rejects exactly the values the server would: a zero or negative
//! interval makes the agent loops spin, and a non-positive process limit makes
//! the process collector useless (issue #88).

/// An inclusive range for one integer setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SettingRange {
    pub min: i32,
    pub max: i32,
}

pub const COLLECTION_INTERVAL_RANGE: SettingRange = SettingRange { min: 1, max: 3600 };
pub const HEARTBEAT_INTERVAL_RANGE: SettingRange = SettingRange { min: 1, max: 60 };
pub const PROCESS_LIMIT_RANGE: SettingRange = SettingRange { min: 1, max: 1000 };

pub fn in_range(value: i64, range: SettingRange) -> bool {
    value >= i64::from(range.min) && value <= i64::from(range.max)
}

/// "NAME must be between MIN and MAX", the message both agents and the server use.
pub fn range_message(name: &str, range: SettingRange) -> String {
    format!("{name} must be between {} and {}", range.min, range.max)
}

/// `None` when `value` is in range, otherwise the range message.
pub fn check_setting(name: &str, value: i64, range: SettingRange) -> Option<String> {
    if in_range(value, range) {
        None
    } else {
        Some(range_message(name, range))
    }
}

/// Strictly parses a whole-string decimal integer and range-checks it.
///
/// Like the C++ `parse_int_setting` (`std::from_chars`): an optional leading
/// `-`, then digits only. No `+`, no whitespace, nothing trailing. The error
/// names `key`: "KEY must be an integer" or the range message.
pub fn parse_int_setting(key: &str, text: &str, range: SettingRange) -> Result<i32, String> {
    let digits = text.strip_prefix('-').unwrap_or(text);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("{key} must be an integer"));
    }
    // Only digits (and a sign) are left, so a parse failure is an overflow,
    // which from_chars reports as out of range.
    match text.parse::<i64>() {
        Ok(value) if in_range(value, range) => Ok(value as i32),
        _ => Err(range_message(key, range)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn given_values_at_the_edges_when_checked_then_only_the_inclusive_range_passes() {
        // GIVEN the heartbeat range 1..=60
        // WHEN values at and just past each edge are checked
        // THEN the edges pass and the values past them fail with the shared message
        assert!(check_setting("heartbeat", 1, HEARTBEAT_INTERVAL_RANGE).is_none());
        assert!(check_setting("heartbeat", 60, HEARTBEAT_INTERVAL_RANGE).is_none());
        assert_eq!(
            check_setting("heartbeat", 0, HEARTBEAT_INTERVAL_RANGE).as_deref(),
            Some("heartbeat must be between 1 and 60")
        );
        assert!(check_setting("heartbeat", 61, HEARTBEAT_INTERVAL_RANGE).is_some());
    }

    #[test]
    fn given_well_formed_text_when_parsed_then_the_value_is_returned() {
        // GIVEN in-range decimal text
        // WHEN it is parsed
        // THEN the integer comes back
        assert_eq!(parse_int_setting("INTERVAL", "30", COLLECTION_INTERVAL_RANGE), Ok(30));
        assert_eq!(
            parse_int_setting("INTERVAL", "3600", COLLECTION_INTERVAL_RANGE),
            Ok(3600)
        );
    }

    #[test]
    fn given_malformed_text_when_parsed_then_the_error_names_the_key() {
        // GIVEN text that is not a bare decimal integer
        // WHEN it is parsed
        // THEN the error says the key must be an integer
        for text in ["", "-", "+5", " 5", "5 ", "5s", "0x10", "1.5"] {
            assert_eq!(
                parse_int_setting("PROCESS_LIMIT", text, PROCESS_LIMIT_RANGE),
                Err("PROCESS_LIMIT must be an integer".to_string()),
                "{text:?}"
            );
        }
    }

    #[test]
    fn given_out_of_range_text_when_parsed_then_the_error_is_the_range_message() {
        // GIVEN integers outside the range, including ones that overflow i64
        // WHEN they are parsed
        // THEN the error is the range message
        for text in ["0", "-1", "1001", "99999999999999999999999"] {
            assert_eq!(
                parse_int_setting("PROCESS_LIMIT", text, PROCESS_LIMIT_RANGE),
                Err("PROCESS_LIMIT must be between 1 and 1000".to_string()),
                "{text:?}"
            );
        }
    }
}
