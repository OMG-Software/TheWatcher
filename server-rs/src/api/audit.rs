//! AUDIT log lines for authentication and authorization events (`audit` and
//! `sanitize_audit_text` of `server/api.cpp`).

use thewatcher::log_settings::LogLevel;

/// Replaces control characters and quotes so a value is safe inside a quoted
/// log field, and bounds its length (256 bytes, so a login of the longest
/// allowed length, 254, is never cut; cut on a character boundary: the C++
/// cut bytes, which could leave half a character in the log).
pub fn sanitize_audit_text(text: &str) -> String {
    const MAX_LEN: usize = 256;
    let kept = thewatcher::text_safety::truncate_utf8(text, MAX_LEN);
    let mut out: String = kept
        .chars()
        .map(|c| {
            if c.is_ascii_control() || c == '"' || c == '\\' {
                '?'
            } else {
                c
            }
        })
        .collect();
    if kept.len() < text.len() {
        out.push_str("...");
    }
    out
}

/// The AUDIT line (without the log prefix): `event`, `outcome`, `user`,
/// `source` and, when not empty, `target`.
pub fn audit_line(event: &str, outcome: &str, user: &str, source: &str, target: &str) -> String {
    let mut line = format!(
        "AUDIT event={event} outcome={outcome} user=\"{}\" source={}",
        sanitize_audit_text(user),
        sanitize_audit_text(source)
    );
    if !target.is_empty() {
        line.push_str(&format!(" target=\"{}\"", sanitize_audit_text(target)));
    }
    line
}

/// Writes one key=value AUDIT line at NOTICE. user/source/target are
/// sanitised, so a hostile username cannot forge or split log lines.
pub fn audit(event: &str, outcome: &str, user: &str, source: &str, target: &str) {
    thewatcher::logging::install().write(
        LogLevel::Notice,
        "audit",
        &audit_line(event, outcome, user, source, target),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn given_hostile_text_when_audited_then_quotes_and_control_characters_are_replaced() {
        // GIVEN a user name with a quote, a newline and a backslash
        // WHEN the line is built
        let line = audit_line("login", "failure", "a\"b\nc\\d", "10.0.0.1", "");
        // THEN none of them survives
        assert_eq!(
            line,
            "AUDIT event=login outcome=failure user=\"a?b?c?d\" source=10.0.0.1"
        );
    }

    #[test]
    fn given_a_long_target_when_audited_then_it_is_cut_with_an_ellipsis() {
        // GIVEN a target longer than 256 bytes
        let line = audit_line("e", "o", "u", "s", &"x".repeat(300));
        // THEN it is cut at 256 bytes and marked
        assert!(line.ends_with(&format!("target=\"{}...\"", "x".repeat(256))));
    }

    #[test]
    fn given_a_login_of_the_longest_allowed_length_when_audited_then_it_is_kept_whole() {
        // GIVEN a 254-byte login, the longest an email address may be (ADR-0020)
        let login = format!("{}@example.com", "a".repeat(254 - "@example.com".len()));
        // WHEN it is audited as the user
        let line = audit_line("login", "failure", &login, "10.0.0.1", "");
        // THEN the whole login is in the line, with no ellipsis
        assert!(line.contains(&format!("user=\"{login}\"")), "{line}");
    }
}
