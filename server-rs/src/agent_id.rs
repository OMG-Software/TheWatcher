//! The one agent_id format (port of `server/agent_id.hpp`).

/// The longest agent_id enrollment accepts.
pub const MAX_AGENT_ID_LENGTH: usize = 64;

/// agent_id is a routing identity, a database key and a part of the ZAP
/// session identity, so it is limited to letters, digits and "._-": no ':'
/// (the session identity separator), no control characters and nothing that
/// is not ASCII. Enrollment checks it before creating an agent and the data
/// plane checks it on every frame, so a peer cannot get an unvalidated
/// identity into storage or JSON even with CURVE disabled.
pub fn is_valid_agent_id(agent_id: &str) -> bool {
    !agent_id.is_empty()
        && agent_id.len() <= MAX_AGENT_ID_LENGTH
        && agent_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn given_ids_of_letters_digits_and_dot_underscore_dash_when_checked_then_they_are_valid() {
        // GIVEN ids built from the allowed alphabet
        // WHEN checked
        // THEN they are valid
        for id in [
            "a",
            "node-1",
            "Node_2.example",
            "0",
            "A-b_c.D",
            "123e4567-e89b-12d3-a456-426614174000",
        ] {
            assert!(is_valid_agent_id(id), "{id}");
        }
    }

    #[test]
    fn given_an_empty_id_when_checked_then_it_is_invalid() {
        // GIVEN an empty id
        // WHEN checked
        // THEN it is invalid
        assert!(!is_valid_agent_id(""));
    }

    #[test]
    fn given_ids_at_and_over_the_length_limit_when_checked_then_only_64_bytes_or_fewer_are_valid() {
        // GIVEN ids of 64 and 65 characters
        // WHEN checked
        // THEN the longest accepted is 64
        assert_eq!(MAX_AGENT_ID_LENGTH, 64);
        assert!(is_valid_agent_id(&"a".repeat(64)));
        assert!(!is_valid_agent_id(&"a".repeat(65)));
    }

    #[test]
    fn given_ids_with_a_separator_control_or_other_character_when_checked_then_they_are_invalid() {
        // GIVEN ids with the ZAP identity separator, whitespace, control characters,
        // a NUL, path characters and non-ASCII text
        // WHEN checked
        // THEN every one is invalid
        for id in [
            "a:b",
            "a b",
            " a",
            "a ",
            "a\n",
            "a\tb",
            "a\0b",
            "a/b",
            "a\\b",
            "a;b",
            "a'b",
            "a\"b",
            "<a>",
            "a@b",
            "caf\u{e9}",
            "\u{1f600}",
        ] {
            assert!(!is_valid_agent_id(id), "{id:?}");
        }
    }
}
