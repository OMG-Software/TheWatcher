//! Stored integer settings (port of `server/setting_parse.hpp`).

/// Parses a stored integer setting the way `std::stoi` does (leading
/// whitespace and a sign are allowed), but only when the whole value is
/// consumed. A value that is not a whole number, has trailing text or does
/// not fit an `i32` logs a warning and yields `fallback`, so one bad row in the
/// settings table cannot stop the monitoring loop.
pub fn parse_int_setting(value: &str, fallback: i32, name: &str) -> i32 {
    match value
        .trim_start_matches([' ', '\t', '\n', '\r', '\x0b', '\x0c'])
        .parse::<i32>()
    {
        Ok(parsed) if !value.is_empty() => parsed,
        _ => {
            log::warn!("Ignoring invalid integer setting {name}='{value}'; using {fallback}");
            fallback
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn given_whole_numbers_when_parsed_then_the_value_is_returned() {
        // GIVEN stored settings that are whole numbers, with std::stoi's leniency
        // WHEN parsed
        // THEN the value is returned
        assert_eq!(parse_int_setting("42", 7, "x"), 42);
        assert_eq!(parse_int_setting("-5", 7, "x"), -5);
        assert_eq!(parse_int_setting("+5", 7, "x"), 5);
        assert_eq!(parse_int_setting("  9", 7, "x"), 9);
        assert_eq!(parse_int_setting("\t\n10", 7, "x"), 10);
        assert_eq!(parse_int_setting("007", 3, "x"), 7);
    }

    #[test]
    fn given_values_that_are_not_a_whole_number_when_parsed_then_the_fallback_is_used() {
        // GIVEN empty, text, trailing text, fractions, hex and blanks
        // WHEN parsed
        // THEN the fallback is used, so one bad row cannot stop the monitoring loop
        for value in ["", "abc", "12abc", "12 ", "1.5", "0x10", " ", "-", "+", "- 5", "1e3"] {
            assert_eq!(parse_int_setting(value, 99, "x"), 99, "{value:?}");
        }
    }

    #[test]
    fn given_values_outside_the_int_range_when_parsed_then_the_fallback_is_used() {
        // GIVEN values at and one past each end of an int
        // WHEN parsed
        // THEN the ends are read and the values past them fall back
        assert_eq!(parse_int_setting("2147483647", 99, "x"), i32::MAX);
        assert_eq!(parse_int_setting("2147483648", 99, "x"), 99);
        assert_eq!(parse_int_setting("-2147483648", 99, "x"), i32::MIN);
        assert_eq!(parse_int_setting("-2147483649", 99, "x"), 99);
    }
}
