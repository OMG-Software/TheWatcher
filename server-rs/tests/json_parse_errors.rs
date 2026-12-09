//! Malformed JSON documents and the message nlohmann/json 3.12.0, the C++
//! server's parser, gives for each (PR #203 review). The expected messages
//! were produced by nlohmann/json 3.12.0 itself (`json::parse` on each
//! input), so a request body the C++ server answered with a 400 gets the same
//! text from the Rust server. Bytes nlohmann would echo that are not UTF-8
//! are shown replaced (U+FFFD), as a response cannot carry them.

use thewatcher_server::json;

/// Each input with nlohmann's message for it.
const REJECTED: &[(&[u8], &str)] = &[
    (
        b"",
        "[json.exception.parse_error.101] parse error at line 1, column 1: attempting to parse an empty input; check that your input string or stream contains the expected JSON",
    ),
    (
        b"   ",
        "[json.exception.parse_error.101] parse error at line 1, column 4: syntax error while parsing value - unexpected end of input; expected '[', '{', or a literal",
    ),
    (
        b"{\"a\": }",
        "[json.exception.parse_error.101] parse error at line 1, column 7: syntax error while parsing value - unexpected '}'; expected '[', '{', or a literal",
    ),
    (
        b"{\"a\":1,}",
        "[json.exception.parse_error.101] parse error at line 1, column 8: syntax error while parsing object key - unexpected '}'; expected string literal",
    ),
    (
        b"[1,2,]",
        "[json.exception.parse_error.101] parse error at line 1, column 6: syntax error while parsing value - unexpected ']'; expected '[', '{', or a literal",
    ),
    (
        b"[1 2]",
        "[json.exception.parse_error.101] parse error at line 1, column 4: syntax error while parsing array - unexpected number literal; expected ']'",
    ),
    (
        b"{\"a\" 1}",
        "[json.exception.parse_error.101] parse error at line 1, column 6: syntax error while parsing object separator - unexpected number literal; expected ':'",
    ),
    (
        b"{1:2}",
        "[json.exception.parse_error.101] parse error at line 1, column 2: syntax error while parsing object key - unexpected number literal; expected string literal",
    ),
    (
        b"{\"a\":1 \"b\":2}",
        "[json.exception.parse_error.101] parse error at line 1, column 10: syntax error while parsing object - unexpected string literal; expected '}'",
    ),
    (
        b"tru",
        "[json.exception.parse_error.101] parse error at line 1, column 4: syntax error while parsing value - invalid literal; last read: 'tru'",
    ),
    (
        b"nul",
        "[json.exception.parse_error.101] parse error at line 1, column 4: syntax error while parsing value - invalid literal; last read: 'nul'",
    ),
    (
        b"falsy",
        "[json.exception.parse_error.101] parse error at line 1, column 5: syntax error while parsing value - invalid literal; last read: 'falsy'",
    ),
    (
        b"{\"a\": tru}",
        "[json.exception.parse_error.101] parse error at line 1, column 10: syntax error while parsing value - invalid literal; last read: '\"a\": tru}'",
    ),
    (
        b"[1, x]",
        "[json.exception.parse_error.101] parse error at line 1, column 5: syntax error while parsing value - invalid literal; last read: '1, x'",
    ),
    (
        b"\"abc",
        "[json.exception.parse_error.101] parse error at line 1, column 5: syntax error while parsing value - invalid string: missing closing quote; last read: '\"abc'",
    ),
    (
        b"\"a\x01b\"",
        "[json.exception.parse_error.101] parse error at line 1, column 3: syntax error while parsing value - invalid string: control character U+0001 (SOH) must be escaped to \\u0001; last read: '\"a<U+0001>'",
    ),
    (
        b"\"a\x0ab\"",
        "[json.exception.parse_error.101] parse error at line 2, column 0: syntax error while parsing value - invalid string: control character U+000A (LF) must be escaped to \\u000A or \\n; last read: '\"a<U+000A>'",
    ),
    (
        b"\"\\q\"",
        "[json.exception.parse_error.101] parse error at line 1, column 3: syntax error while parsing value - invalid string: forbidden character after backslash; last read: '\"\\q'",
    ),
    (
        b"\"\\u12G4\"",
        "[json.exception.parse_error.101] parse error at line 1, column 6: syntax error while parsing value - invalid string: '\\u' must be followed by 4 hex digits; last read: '\"\\u12G'",
    ),
    (
        b"\"\\uD800\"",
        "[json.exception.parse_error.101] parse error at line 1, column 8: syntax error while parsing value - invalid string: surrogate U+D800..U+DBFF must be followed by U+DC00..U+DFFF; last read: '\"\\uD800\"'",
    ),
    (
        b"\"\\uD800\\u0041\"",
        "[json.exception.parse_error.101] parse error at line 1, column 13: syntax error while parsing value - invalid string: surrogate U+D800..U+DBFF must be followed by U+DC00..U+DFFF; last read: '\"\\uD800\\u0041'",
    ),
    (
        b"\"\\uDC00\"",
        "[json.exception.parse_error.101] parse error at line 1, column 7: syntax error while parsing value - invalid string: surrogate U+DC00..U+DFFF must follow U+D800..U+DBFF; last read: '\"\\uDC00'",
    ),
    (
        b"\"\xff\"",
        "[json.exception.parse_error.101] parse error at line 1, column 2: syntax error while parsing value - invalid string: ill-formed UTF-8 byte; last read: '\"�'",
    ),
    (
        b"\"\xe0\x80\x80\"",
        "[json.exception.parse_error.101] parse error at line 1, column 3: syntax error while parsing value - invalid string: ill-formed UTF-8 byte; last read: '\"��'",
    ),
    (
        b"-",
        "[json.exception.parse_error.101] parse error at line 1, column 2: syntax error while parsing value - invalid number; expected digit after '-'; last read: '-'",
    ),
    (
        b"-a",
        "[json.exception.parse_error.101] parse error at line 1, column 2: syntax error while parsing value - invalid number; expected digit after '-'; last read: '-a'",
    ),
    (
        b"1.",
        "[json.exception.parse_error.101] parse error at line 1, column 3: syntax error while parsing value - invalid number; expected digit after '.'; last read: '1.'",
    ),
    (
        b"1.e5",
        "[json.exception.parse_error.101] parse error at line 1, column 3: syntax error while parsing value - invalid number; expected digit after '.'; last read: '1.e'",
    ),
    (
        b"1e",
        "[json.exception.parse_error.101] parse error at line 1, column 3: syntax error while parsing value - invalid number; expected '+', '-', or digit after exponent; last read: '1e'",
    ),
    (
        b"1e+",
        "[json.exception.parse_error.101] parse error at line 1, column 4: syntax error while parsing value - invalid number; expected digit after exponent sign; last read: '1e+'",
    ),
    (
        b"01",
        "[json.exception.parse_error.101] parse error at line 1, column 2: syntax error while parsing value - unexpected number literal; expected end of input",
    ),
    (
        b"1e999",
        "[json.exception.out_of_range.406] number overflow parsing '1e999'",
    ),
    (
        b"-1e999",
        "[json.exception.out_of_range.406] number overflow parsing '-1e999'",
    ),
    (
        b"1 2",
        "[json.exception.parse_error.101] parse error at line 1, column 3: syntax error while parsing value - unexpected number literal; expected end of input",
    ),
    (
        b"{\"a\":1}}",
        "[json.exception.parse_error.101] parse error at line 1, column 8: syntax error while parsing value - unexpected '}'; expected end of input",
    ),
    (
        b"\xef\xbb",
        "[json.exception.parse_error.101] parse error at line 1, column 3: syntax error while parsing value - invalid BOM; must be 0xEF 0xBB 0xBF if given; last read: '�'",
    ),
    (
        b"\x00",
        "[json.exception.parse_error.101] parse error at line 1, column 1: attempting to parse an empty input; check that your input string or stream contains the expected JSON",
    ),
    (
        b"[",
        "[json.exception.parse_error.101] parse error at line 1, column 2: syntax error while parsing value - unexpected end of input; expected '[', '{', or a literal",
    ),
    (
        b"{",
        "[json.exception.parse_error.101] parse error at line 1, column 2: syntax error while parsing object key - unexpected end of input; expected string literal",
    ),
    (
        b"{\"a\"",
        "[json.exception.parse_error.101] parse error at line 1, column 5: syntax error while parsing object separator - unexpected end of input; expected ':'",
    ),
    (
        b"{\"a\":",
        "[json.exception.parse_error.101] parse error at line 1, column 6: syntax error while parsing value - unexpected end of input; expected '[', '{', or a literal",
    ),
    (
        b"{\x0a  \"a\": 1,\x0a  \"b\": \x0a}",
        "[json.exception.parse_error.101] parse error at line 4, column 1: syntax error while parsing value - unexpected '}'; expected '[', '{', or a literal",
    ),
    (
        b"[1,\x0d\x0a2,\x0a]",
        "[json.exception.parse_error.101] parse error at line 3, column 1: syntax error while parsing value - unexpected ']'; expected '[', '{', or a literal",
    ),
    (
        b"\"a\x09b\"",
        "[json.exception.parse_error.101] parse error at line 1, column 3: syntax error while parsing value - invalid string: control character U+0009 (HT) must be escaped to \\u0009 or \\t; last read: '\"a<U+0009>'",
    ),
    (
        b"{\"a\":\"b\"\x0a,}",
        "[json.exception.parse_error.101] parse error at line 2, column 2: syntax error while parsing object key - unexpected '}'; expected string literal",
    ),
    (
        b"]",
        "[json.exception.parse_error.101] parse error at line 1, column 1: syntax error while parsing value - unexpected ']'; expected '[', '{', or a literal",
    ),
    (
        b":",
        "[json.exception.parse_error.101] parse error at line 1, column 1: syntax error while parsing value - unexpected ':'; expected '[', '{', or a literal",
    ),
    (
        b"@",
        "[json.exception.parse_error.101] parse error at line 1, column 1: syntax error while parsing value - invalid literal; last read: '@'",
    ),
    (
        b"{\"a\":1}x",
        "[json.exception.parse_error.101] parse error at line 1, column 8: syntax error while parsing value - invalid literal; last read: '1}x'; expected end of input",
    ),
    (
        b"[1]\x0a\x0a  ]",
        "[json.exception.parse_error.101] parse error at line 3, column 3: syntax error while parsing value - unexpected ']'; expected end of input",
    ),
    (
        b"NaN",
        "[json.exception.parse_error.101] parse error at line 1, column 1: syntax error while parsing value - invalid literal; last read: 'N'",
    ),
    (
        b"+1",
        "[json.exception.parse_error.101] parse error at line 1, column 1: syntax error while parsing value - invalid literal; last read: '+'",
    ),
    (
        b".5",
        "[json.exception.parse_error.101] parse error at line 1, column 1: syntax error while parsing value - invalid literal; last read: '.'",
    ),
    (
        b"{\"a\":[1,{\"b\":}]}",
        "[json.exception.parse_error.101] parse error at line 1, column 14: syntax error while parsing value - unexpected '}'; expected '[', '{', or a literal",
    ),
    (
        b"{\"a\":\"\x00\"}",
        "[json.exception.parse_error.101] parse error at line 1, column 7: syntax error while parsing value - invalid string: control character U+0000 (NUL) must be escaped to \\u0000; last read: '\"<U+0000>'",
    ),
    (
        b"\"abc\\",
        "[json.exception.parse_error.101] parse error at line 1, column 6: syntax error while parsing value - invalid string: forbidden character after backslash; last read: '\"abc\\'",
    ),
    (
        b"\"\\u12",
        "[json.exception.parse_error.101] parse error at line 1, column 6: syntax error while parsing value - invalid string: '\\u' must be followed by 4 hex digits; last read: '\"\\u12'",
    ),
    (
        b"[1,2",
        "[json.exception.parse_error.101] parse error at line 1, column 5: syntax error while parsing array - unexpected end of input; expected ']'",
    ),
    (
        b"{\"a\":1,\"b\"",
        "[json.exception.parse_error.101] parse error at line 1, column 11: syntax error while parsing object separator - unexpected end of input; expected ':'",
    ),
    (
        b"\"\xf4\x90\x80\x80\"",
        "[json.exception.parse_error.101] parse error at line 1, column 3: syntax error while parsing value - invalid string: ill-formed UTF-8 byte; last read: '\"��'",
    ),
    (
        b"\"\xed\xa0\x80\"",
        "[json.exception.parse_error.101] parse error at line 1, column 3: syntax error while parsing value - invalid string: ill-formed UTF-8 byte; last read: '\"��'",
    ),
    (
        b" \x09\x0d\x0ax",
        "[json.exception.parse_error.101] parse error at line 2, column 1: syntax error while parsing value - invalid literal; last read: ' <U+0009><U+000D><U+000A>x'",
    ),
    (
        b"true false",
        "[json.exception.parse_error.101] parse error at line 1, column 10: syntax error while parsing value - unexpected false literal; expected end of input",
    ),
    (
        b"[,]",
        "[json.exception.parse_error.101] parse error at line 1, column 2: syntax error while parsing value - unexpected ','; expected '[', '{', or a literal",
    ),
    (
        b"{,}",
        "[json.exception.parse_error.101] parse error at line 1, column 2: syntax error while parsing object key - unexpected ','; expected string literal",
    ),
    (
        b"\"\\uD800\\uDBFF\"",
        "[json.exception.parse_error.101] parse error at line 1, column 13: syntax error while parsing value - invalid string: surrogate U+D800..U+DBFF must be followed by U+DC00..U+DFFF; last read: '\"\\uD800\\uDBFF'",
    ),
    (
        b"\"\\uD800x\"",
        "[json.exception.parse_error.101] parse error at line 1, column 8: syntax error while parsing value - invalid string: surrogate U+D800..U+DBFF must be followed by U+DC00..U+DFFF; last read: '\"\\uD800x'",
    ),
    (
        b"[-]",
        "[json.exception.parse_error.101] parse error at line 1, column 3: syntax error while parsing value - invalid number; expected digit after '-'; last read: '-]'",
    ),
    (
        b"[1e]",
        "[json.exception.parse_error.101] parse error at line 1, column 4: syntax error while parsing value - invalid number; expected '+', '-', or digit after exponent; last read: '1e]'",
    ),
    (
        b"\xef",
        "[json.exception.parse_error.101] parse error at line 1, column 2: syntax error while parsing value - invalid BOM; must be 0xEF 0xBB 0xBF if given; last read: '�'",
    ),
    (
        b"\xef\xbb\xbf",
        "[json.exception.parse_error.101] parse error at line 1, column 4: syntax error while parsing value - unexpected end of input; expected '[', '{', or a literal",
    ),
    (
        b"[1,\x0a  2,\x0a  3\x0a  4]",
        "[json.exception.parse_error.101] parse error at line 4, column 3: syntax error while parsing array - unexpected number literal; expected ']'",
    ),
    (
        b"\"\xc3\"",
        "[json.exception.parse_error.101] parse error at line 1, column 3: syntax error while parsing value - invalid string: ill-formed UTF-8 byte; last read: '\"�\"'",
    ),
    (
        b"{\"key\x1f\": 1}",
        "[json.exception.parse_error.101] parse error at line 1, column 6: syntax error while parsing object key - invalid string: control character U+001F (US) must be escaped to \\u001F; last read: '\"key<U+001F>'; expected string literal",
    ),
    (
        b"\xc3\xa9",
        "[json.exception.parse_error.101] parse error at line 1, column 1: syntax error while parsing value - invalid literal; last read: '�'",
    ),
];

/// Inputs nlohmann accepts, edge cases included.
const ACCEPTED: &[&[u8]] = &[
    b"\xef\xbb\xbf{\"a\":1}",
    b"{\"a\":1}\x00junk",
    b"\"\\u00e9\"",
    b"123456789012345678901234567890",
    b"-9223372036854775809",
    b"{\"a\":1}  \x00",
    b"1e-400",
];

#[test]
fn given_malformed_documents_when_parsed_then_each_error_is_nlohmanns_message() {
    // GIVEN documents nlohmann/json 3.12.0 refuses, with its message for each
    for (input, expected) in REJECTED {
        // WHEN parsed
        let result = json::parse(input);

        // THEN the error is nlohmann's, word for word
        let message = result.expect_err("nlohmann refuses this document").0;
        assert_eq!(&message, expected, "input {:?}", String::from_utf8_lossy(input));
    }
}

#[test]
fn given_a_token_longer_than_64_bytes_when_it_is_refused_then_last_read_shows_only_its_last_64_bytes() {
    // GIVEN an unterminated string of 100 letters
    let input = format!("\"{}", "a".repeat(100));

    // WHEN parsed
    let message = json::parse(input.as_bytes()).expect_err("an unterminated string").0;

    // THEN "last read" shows "..." and the last 64 bytes, where nlohmann shows all 101
    assert_eq!(
        message,
        format!(
            "[json.exception.parse_error.101] parse error at line 1, column 102: syntax error while parsing value - invalid string: missing closing quote; last read: '...{}'",
            "a".repeat(64)
        )
    );
}

#[test]
fn given_a_number_too_large_for_a_double_with_more_than_64_bytes_when_parsed_then_the_overflow_shows_its_last_64_bytes()
{
    // GIVEN a 1 followed by 400 zeros: too large for a double
    let input = format!("1{}", "0".repeat(400));

    // WHEN parsed
    let message = json::parse(input.as_bytes()).expect_err("a number overflow").0;

    // THEN the overflow message shows "..." and the number's last 64 bytes,
    // where nlohmann/json 3.12.0 shows all of it
    assert_eq!(
        message,
        format!(
            "[json.exception.out_of_range.406] number overflow parsing '...{}'",
            &input[input.len() - 64..]
        )
    );
}

#[test]
fn given_a_long_token_cut_inside_a_character_when_it_is_refused_then_last_read_starts_at_the_next_character() {
    // GIVEN an unterminated string of 50 two-byte characters and a letter, so
    // that the last 64 bytes begin with the second byte of a character
    let input = format!("\"{}z", "é".repeat(50));

    // WHEN parsed
    let message = json::parse(input.as_bytes()).expect_err("an unterminated string").0;

    // THEN "last read" starts at the next whole character, with nothing replaced
    let expected_tail = format!("; last read: '...{}z'", "é".repeat(31));
    assert!(message.ends_with(&expected_tail), "{message}");
}

#[test]
fn given_documents_nlohmann_accepts_when_parsed_then_each_is_accepted() {
    // GIVEN documents nlohmann/json 3.12.0 accepts: a byte order mark, a NUL
    // byte that ends the input, integers too large for 64 bits, an underflow
    for input in ACCEPTED {
        // WHEN parsed
        let result = json::parse(input);

        // THEN it is a value
        assert!(result.is_ok(), "input {:?}: {result:?}", String::from_utf8_lossy(input));
    }
}

#[test]
fn given_integers_beyond_64_bits_when_parsed_then_they_are_the_doubles_nlohmann_makes_of_them() {
    // GIVEN integers just past the 64-bit range, one far past it, and the
    // range's own ends. nlohmann/json 3.12.0 parses the first three as the
    // doubles 1.8446744073709552e+19, -9.223372036854776e+18 and 1e+30, and
    // keeps the ends as integers
    let cases: [(&[u8], serde_json::Value); 6] = [
        (
            b"18446744073709551616",
            serde_json::json!(18_446_744_073_709_551_616.0_f64),
        ),
        (
            b"-9223372036854775809",
            serde_json::json!(-9_223_372_036_854_775_809.0_f64),
        ),
        (b"1000000000000000000000000000000", serde_json::json!(1e30_f64)),
        (
            b"{\"n\":18446744073709551616}",
            serde_json::json!({ "n": 18_446_744_073_709_551_616.0_f64 }),
        ),
        (b"18446744073709551615", serde_json::json!(u64::MAX)),
        (b"-9223372036854775808", serde_json::json!(i64::MIN)),
    ];
    for (input, expected) in cases {
        // WHEN parsed
        let value = json::parse(input).expect("nlohmann accepts it");

        // THEN it is the same number nlohmann makes of it
        assert_eq!(value, expected, "input {:?}", String::from_utf8_lossy(input));
    }
}

/// `depth` arrays, one inside the other.
fn nested_arrays(depth: usize) -> Vec<u8> {
    let mut text = vec![b'['; depth];
    text.extend(std::iter::repeat_n(b']', depth));
    text
}

#[test]
fn given_documents_nested_up_to_127_levels_when_parsed_then_they_are_accepted_and_deeper_ones_are_not() {
    // GIVEN arrays nested 127 and 128 levels deep
    // WHEN parsed
    let at_limit = json::parse(&nested_arrays(127));
    let past_limit = json::parse(&nested_arrays(128));

    // THEN the limit that keeps the server's stack bounded (serde_json's
    // recursion limit) lets 127 levels through and refuses one more with a
    // parse error
    assert!(at_limit.is_ok(), "{at_limit:?}");
    let message = past_limit.expect_err("past the limit").0;
    assert!(
        message.starts_with("[json.exception.parse_error.101] parse error at line 1, column "),
        "{message}"
    );
}

#[test]
fn given_a_document_nested_100000_levels_deep_when_parsed_then_it_is_refused_without_exhausting_the_stack() {
    // GIVEN arrays nested 100 000 levels deep, which recursion over a value
    // that deep would need far more stack than a thread has
    let text = nested_arrays(100_000);

    // WHEN parsed
    let result = json::parse(&text);

    // THEN it is a parse error, and the test thread is still here to see it
    assert!(result.is_err());
}

#[test]
fn given_a_nul_byte_after_a_document_when_parsed_then_what_follows_it_is_ignored() {
    // GIVEN an object followed by a NUL byte and text that is not JSON
    let input = b"{\"a\":1}\x00junk";

    // WHEN parsed
    let value = json::parse(input).expect("nlohmann stops at the NUL byte");

    // THEN the value is the object before it, as nlohmann reads it
    assert_eq!(value, serde_json::json!({ "a": 1 }));
}
