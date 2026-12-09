//! The C++ standard library's `std::stoi` and `std::stoll`, for the stored
//! settings the C++ server read with them (`offline_after_seconds`, the
//! retention periods, the report schedule).
//!
//! Both skip leading white space and accept one sign. `std::stoi` stops at the
//! first character that is not a digit (so "12abc" is 12); the report code
//! additionally demands that the whole text was used. Where the C++ function
//! throws (no digits, value out of range) these return `None`.

fn is_c_space(ch: char) -> bool {
    matches!(ch, ' ' | '\t' | '\n' | '\x0b' | '\x0c' | '\r')
}

/// Splits `text` into the sign, the leading digits and the unparsed rest.
fn scan(text: &str) -> Option<(bool, &str, &str)> {
    let trimmed = text.trim_start_matches(is_c_space);
    let (negative, unsigned) = match trimmed.as_bytes().first() {
        Some(b'-') => (true, &trimmed[1..]),
        Some(b'+') => (false, &trimmed[1..]),
        _ => (false, trimmed),
    };
    let digits_len = unsigned.bytes().take_while(u8::is_ascii_digit).count();
    if digits_len == 0 {
        return None;
    }
    Some((negative, &unsigned[..digits_len], &unsigned[digits_len..]))
}

fn to_i64(negative: bool, digits: &str) -> Option<i64> {
    let mut magnitude: i128 = 0;
    for digit in digits.bytes() {
        magnitude = magnitude * 10 + i128::from(digit - b'0');
        if magnitude > i128::from(i64::MAX) + 1 {
            return None;
        }
    }
    i64::try_from(if negative { -magnitude } else { magnitude }).ok()
}

/// `std::stoi(text)`: the number at the start of `text`, ignoring whatever
/// follows it; `None` where the C++ throws.
pub fn stoi(text: &str) -> Option<i32> {
    let (negative, digits, _) = scan(text)?;
    i32::try_from(to_i64(negative, digits)?).ok()
}

/// `std::stoll(text, &used)` with the check `used == text.size()`: the whole
/// of `text` must be one number; `None` otherwise or where the C++ throws.
pub fn stoll_whole(text: &str) -> Option<i64> {
    let (negative, digits, rest) = scan(text)?;
    if !rest.is_empty() {
        return None;
    }
    to_i64(negative, digits)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn given_text_with_trailing_junk_when_stoi_then_the_leading_number_is_read() {
        // GIVEN settings as std::stoi reads them
        // WHEN parsed
        // THEN the leading number counts and the rest is ignored
        assert_eq!(stoi("12abc"), Some(12));
        assert_eq!(stoi("  -7"), Some(-7));
        assert_eq!(stoi("+3"), Some(3));
        assert_eq!(stoi("5.9"), Some(5));
    }

    #[test]
    fn given_text_without_a_number_or_out_of_range_when_stoi_then_none() {
        // GIVEN text where std::stoi throws
        // WHEN parsed
        // THEN there is no value
        for text in ["", "abc", "-", " ", "2147483648", "-2147483649"] {
            assert_eq!(stoi(text), None, "{text:?}");
        }
        assert_eq!(stoi("2147483647"), Some(i32::MAX));
        assert_eq!(stoi("-2147483648"), Some(i32::MIN));
    }

    #[test]
    fn given_text_when_stoll_whole_then_only_a_whole_number_counts() {
        // GIVEN the report settings' strict reader
        // WHEN parsed
        // THEN junk after the number, empty text and overflow are rejected
        assert_eq!(stoll_whole("1700000000000"), Some(1_700_000_000_000));
        assert_eq!(stoll_whole("-5"), Some(-5));
        assert_eq!(stoll_whole("123junk"), None);
        assert_eq!(stoll_whole(""), None);
        assert_eq!(stoll_whole("99999999999999999999"), None);
        assert_eq!(stoll_whole("-9223372036854775808"), Some(i64::MIN));
    }

    #[test]
    fn given_forty_digits_when_parsed_then_it_is_out_of_range_rather_than_a_panic() {
        // GIVEN a stored setting of forty digits, far beyond i64 and i128 alike
        let forty = "9".repeat(40);
        // WHEN parsed
        // THEN both parsers report it out of range
        assert_eq!(stoi(&forty), None);
        assert_eq!(stoll_whole(&forty), None);
        assert_eq!(stoll_whole(&format!("-{forty}")), None);
    }
}
