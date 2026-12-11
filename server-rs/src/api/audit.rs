//! AUDIT log lines for authentication and authorization events (`audit` and
//! `sanitize_audit_text` of `server/api.cpp`).

use thewatcher::log_settings::LogLevel;

/// Replaces control characters and quotes so a value is safe inside a quoted
/// log field, and bounds its length to 256 bytes. A value of up to 256 bytes
/// is kept whole, so a login of the longest allowed length, 254, is never cut;
/// a longer one is cut to 253 bytes and marked `...`, the ellipsis inside the
/// 256. The cut is on a character boundary: the C++ cut bytes, which could
/// leave half a character in the log.
pub fn sanitize_audit_text(text: &str) -> String {
    const MAX_LEN: usize = 256;
    const ELLIPSIS: &str = "...";
    let kept = if text.len() <= MAX_LEN {
        text
    } else {
        thewatcher::text_safety::truncate_utf8(text, MAX_LEN - ELLIPSIS.len())
    };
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
        out.push_str(ELLIPSIS);
    }
    out
}

/// The AUDIT line (without the log prefix): `event`, `outcome`, `user`,
/// `source` and, when not empty, `target`.
pub fn audit_line(event: &str, outcome: &str, user: &str, source: &str, target: &str) -> String {
    audit_line_in_tenant(event, outcome, user, source, target, None)
}

/// As [`audit_line`], ending in `tenant=<id>` when `tenant` names the tenant
/// a global user acted in (ADR-0018).
pub fn audit_line_in_tenant(
    event: &str,
    outcome: &str,
    user: &str,
    source: &str,
    target: &str,
    tenant: Option<i64>,
) -> String {
    let mut line = format!(
        "AUDIT event={event} outcome={outcome} user=\"{}\" source={}",
        sanitize_audit_text(user),
        sanitize_audit_text(source)
    );
    if !target.is_empty() {
        line.push_str(&format!(" target=\"{}\"", sanitize_audit_text(target)));
    }
    if let Some(tenant) = tenant {
        line.push_str(&format!(" tenant={tenant}"));
    }
    line
}

/// Writes one key=value AUDIT line at NOTICE. user/source/target are
/// sanitised, so a hostile username cannot forge or split log lines.
pub fn audit(event: &str, outcome: &str, user: &str, source: &str, target: &str) {
    audit_in_tenant(event, outcome, user, source, target, None);
}

/// As [`audit`], naming the tenant a global user acted in.
pub fn audit_in_tenant(event: &str, outcome: &str, user: &str, source: &str, target: &str, tenant: Option<i64>) {
    thewatcher::logging::install().write(
        LogLevel::Notice,
        "audit",
        &audit_line_in_tenant(event, outcome, user, source, target, tenant),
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
        // THEN it is cut and marked, 256 bytes with the ellipsis
        assert!(line.ends_with(&format!("target=\"{}...\"", "x".repeat(253))));
    }

    #[test]
    fn given_values_around_the_limit_when_sanitized_then_256_bytes_are_kept_whole_and_none_comes_out_longer() {
        // GIVEN values of 256 and 257 bytes, and 400 bytes of two-byte characters
        let at_limit = "x".repeat(256);
        let over_limit = "x".repeat(257);
        let wide = "\u{e9}".repeat(200);
        // WHEN they are sanitized
        let (at_limit, over_limit, wide) = (
            sanitize_audit_text(&at_limit),
            sanitize_audit_text(&over_limit),
            sanitize_audit_text(&wide),
        );
        // THEN 256 bytes are kept whole, and a longer value is cut on a character boundary to at most 256
        // bytes, its ellipsis included
        assert_eq!(at_limit, "x".repeat(256));
        assert_eq!(over_limit, format!("{}...", "x".repeat(253)));
        assert!(wide.len() <= 256 && wide.ends_with("..."), "{} bytes", wide.len());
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
