//! Text that comes from the network (port of `common/text_safety.hpp`).
//!
//! Peers are untrusted: their strings may carry control characters (log
//! forging, issue #157) or invalid UTF-8 (issue #56). The server decodes agent
//! payloads with [`crate::proto::lossy`], which replaces invalid UTF-8 with
//! [`replace_invalid_utf8`], so a Rust string here is always valid; what
//! remains is making it safe for a log line and cutting it on a character
//! boundary.

/// The one place peer-supplied strings are made safe for the log (issue #157).
/// Control characters (CR, LF, ESC, DEL, ...) and the Unicode line separators
/// U+0085, U+2028 and U+2029 become '?', so a peer cannot start a fake log line
/// or inject terminal escapes. The result is cut to at most `max_bytes` bytes,
/// never in the middle of a character.
pub fn sanitize_log_text_max(text: &str, max_bytes: usize) -> String {
    let mut out = String::with_capacity(text.len().min(max_bytes));
    for ch in text.chars() {
        let replace = ch.is_ascii_control() || matches!(ch, '\u{0085}' | '\u{2028}' | '\u{2029}');
        let piece = if replace { '?' } else { ch };
        if out.len() + piece.len_utf8() > max_bytes {
            break;
        }
        out.push(piece);
    }
    out
}

/// [`sanitize_log_text_max`] with the C++ default of 64 bytes.
pub fn sanitize_log_text(text: &str) -> String {
    sanitize_log_text_max(text, 64)
}

/// Shortens `text` to at most `max_bytes` without splitting a UTF-8 character.
pub fn truncate_utf8(text: &str, max_bytes: usize) -> &str {
    if text.len() <= max_bytes {
        return text;
    }
    let mut end = max_bytes;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// Returns `bytes` as a string with every byte that is not part of a
/// well-formed UTF-8 sequence replaced by U+FFFD, one replacement per byte, as
/// the C++ `replace_invalid_utf8` does (RFC 3629: overlong forms, surrogates
/// and code points above U+10FFFF are invalid). This differs from
/// `String::from_utf8_lossy`, which replaces a maximal invalid subpart once.
pub fn replace_invalid_utf8(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    let mut rest = bytes;
    loop {
        match std::str::from_utf8(rest) {
            Ok(valid) => {
                out.push_str(valid);
                return out;
            }
            Err(error) => {
                let (valid, after) = rest.split_at(error.valid_up_to());
                // `valid_up_to` marks the longest valid prefix, so this never falls back.
                out.push_str(std::str::from_utf8(valid).unwrap_or_default());
                out.push('\u{FFFD}');
                // One replacement per invalid byte: skip exactly one byte.
                rest = &after[1..];
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn given_invalid_bytes_when_replaced_then_each_invalid_byte_becomes_one_replacement_character() {
        // GIVEN a Latin-1 'e acute', a truncated 3-byte sequence and a lone continuation byte
        let bytes = b"caf\xE9 \xE2\x82 x\x80";
        // WHEN the invalid bytes are replaced
        let text = replace_invalid_utf8(bytes);
        // THEN every invalid byte is one U+FFFD, as the C++ replace_invalid_utf8 does
        assert_eq!(text, "caf\u{FFFD} \u{FFFD}\u{FFFD} x\u{FFFD}");
    }

    #[test]
    fn given_overlong_and_surrogate_forms_when_replaced_then_they_are_invalid_as_in_rfc_3629() {
        // GIVEN an overlong '/' (C0 AF), an encoded surrogate (ED A0 80) and a code point above U+10FFFF
        let bytes = b"\xC0\xAF|\xED\xA0\x80|\xF4\x90\x80\x80";
        // WHEN the invalid bytes are replaced
        let text = replace_invalid_utf8(bytes);
        // THEN every byte of each form is replaced on its own
        assert_eq!(
            text,
            "\u{FFFD}\u{FFFD}|\u{FFFD}\u{FFFD}\u{FFFD}|\u{FFFD}\u{FFFD}\u{FFFD}\u{FFFD}"
        );
    }

    #[test]
    fn given_valid_text_when_replaced_then_it_is_unchanged() {
        // GIVEN valid multi-byte text
        let text = "h\u{e9}llo \u{20AC} \u{1F600}";
        // WHEN invalid bytes are replaced
        // THEN nothing changes
        assert_eq!(replace_invalid_utf8(text.as_bytes()), text);
    }

    #[test]
    fn given_control_characters_and_line_separators_when_sanitized_for_the_log_then_they_become_question_marks() {
        // GIVEN a peer string that tries to forge a log line
        let text = "a\r\nFAKE\u{1b}[31m\u{7f}\u{85}\u{2028}\u{2029}z";
        // WHEN it is made safe for the log
        let safe = sanitize_log_text(text);
        // THEN no control character or line separator survives
        assert_eq!(safe, "a??FAKE?[31m????z");
    }

    #[test]
    fn given_a_long_multibyte_string_when_sanitized_with_a_limit_then_it_is_cut_on_a_character_boundary() {
        // GIVEN 3-byte characters
        let text = "\u{20AC}\u{20AC}\u{20AC}";
        // WHEN the result may hold 7 bytes
        let safe = sanitize_log_text_max(text, 7);
        // THEN only whole characters are kept
        assert_eq!(safe, "\u{20AC}\u{20AC}");
    }

    #[test]
    fn given_a_cut_inside_a_character_when_truncated_then_the_partial_character_is_dropped() {
        // GIVEN "ab" followed by a 2-byte character
        let text = "ab\u{E9}";
        // WHEN cut to 3 bytes, and to 4
        // THEN the partial character goes, and text that fits is untouched
        assert_eq!(truncate_utf8(text, 3), "ab");
        assert_eq!(truncate_utf8(text, 4), text);
    }
}
