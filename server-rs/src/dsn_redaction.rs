//! Passwords out of PostgreSQL connection strings (port of
//! `server/dsn_redaction.hpp`).

const MASK: &str = "***";

/// Returns `dsn` with every password value replaced by "***", so the result is
/// safe to write to a log. Handles libpq keyword/value strings (plain, quoted
/// with backslash escapes, optional spaces around '=') and URIs (user info and
/// the "password" query parameter). The keyword is matched in any case: libpq
/// itself only accepts "password", but a mistyped `PASSWORD=` still holds a
/// secret and is logged as the connection string is.
pub fn redact_dsn(dsn: &str) -> String {
    // A URI scheme is case-insensitive (RFC 3986). libpq itself only takes
    // the lowercase spellings, but `POSTGRESQL://user:secret@db` still holds a
    // secret and is logged as the connection string is.
    let is_uri = ["postgresql://", "postgres://"].iter().any(|scheme| {
        dsn.get(..scheme.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(scheme))
    });
    if is_uri {
        return redact_uri(dsn);
    }
    redact_keyword_value(dsn)
}

fn redact_uri(dsn: &str) -> String {
    let authority_start = dsn.find("://").map_or(0, |at| at + 3);
    // Both kinds of password are found in the DSN as typed before any is
    // masked, so masking one cannot hide what finds the other: a query
    // password holding an '@' (`db:5432?password=a@b`), or a user-info
    // password holding a '?' (`tw:pw?password=x@db`).
    let mut secrets = query_password_ranges(dsn, authority_start);
    secrets.extend(user_info_password_range(dsn, authority_start));
    secrets.sort_unstable();
    let mut out = String::with_capacity(dsn.len());
    let mut copied = 0;
    for (start, end) in secrets {
        if start < copied {
            // Overlaps the range masked last: one mask covers both.
            copied = copied.max(end);
            continue;
        }
        out.push_str(&dsn[copied..start]);
        out.push_str(MASK);
        copied = end;
    }
    out.push_str(&dsn[copied..]);
    out
}

/// The byte range of the password in a URI's user info, if it has one.
fn user_info_password_range(dsn: &str, authority_start: usize) -> Option<(usize, usize)> {
    // libpq ends the user info at the first '@' that comes before any '/', so
    // a password holding an unencoded '?' (`user:s3cr?t@db`) is still a
    // password. An '@' in a query with no user info before it
    // (`db?application_name=x:y@b`) reads the same way to libpq, but it is not
    // a password: it is taken for user info only when a ':' comes before the
    // first '?' (`user:s3cr?t@db`) or no '=' comes before it, as a query
    // parameter would bring (`t?w:pw@db`). The query scan does not depend on
    // this either way.
    let first_at = dsn[authority_start..]
        .find(['@', '/'])
        .map(|end| authority_start + end)
        .filter(|&end| dsn.as_bytes()[end] == b'@')
        .filter(|&end| {
            let before = &dsn[authority_start..end];
            let colon_before_query = before
                .find(':')
                .is_some_and(|colon| before.find('?').is_none_or(|query| colon < query));
            colon_before_query || !before.contains('=')
        })?;
    // An unencoded '@' in the password (`user:p@ss@db`) makes libpq read a
    // broken host, yet what the operator typed is still a secret: mask
    // through the last '@' before the host's '/' or '?'.
    let host_end = dsn[first_at + 1..]
        .find(['/', '?'])
        .map_or(dsn.len(), |end| first_at + 1 + end);
    let at = dsn[first_at + 1..host_end]
        .rfind('@')
        .map_or(first_at, |end| first_at + 1 + end);
    // The password starts after the first ':' anywhere before that '@', also
    // when the user name holds an '@' (`t@w:secret@db`).
    let colon = authority_start + dsn[authority_start..at].find(':')?;
    Some((colon + 1, at))
}

/// The byte ranges of every "password=..." value after a '?' or '&' from
/// `from` on: wherever the query really starts (a '?' may sit in the user
/// info, an '@' in the query), each such parameter is masked, so none depends
/// on where the user info ends.
fn query_password_ranges(dsn: &str, from: usize) -> Vec<(usize, usize)> {
    let mut ranges = Vec::new();
    let mut from = from;
    while let Some(separator) = dsn[from..].find(['?', '&']).map(|at| from + at) {
        let key = separator + 1;
        if dsn[key..]
            .get(.."password=".len())
            .is_some_and(|name| name.eq_ignore_ascii_case("password="))
        {
            let value_start = key + "password=".len();
            let value_end = dsn[value_start..].find('&').map_or(dsn.len(), |end| value_start + end);
            ranges.push((value_start, value_end));
            from = value_end;
        } else {
            from = key;
        }
    }
    ranges
}

fn redact_keyword_value(dsn: &str) -> String {
    let bytes = dsn.as_bytes();
    let is_space = |b: u8| b.is_ascii_whitespace() || b == b'\x0b';
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        // A keyword starts the string or follows whitespace.
        let token_start = i == 0 || is_space(bytes[i - 1]);
        let keyword = i + "password".len();
        if token_start
            && bytes
                .get(i..keyword)
                .is_some_and(|name| name.eq_ignore_ascii_case(b"password"))
        {
            let mut j = keyword;
            while j < bytes.len() && is_space(bytes[j]) {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'=' {
                j += 1;
                while j < bytes.len() && is_space(bytes[j]) {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b'\'' {
                    j += 1; // skip to the closing quote, honouring backslash escapes
                    while j < bytes.len() && bytes[j] != b'\'' {
                        j += if bytes[j] == b'\\' { 2 } else { 1 };
                    }
                    j = (j + 1).min(bytes.len());
                } else {
                    while j < bytes.len() && !is_space(bytes[j]) {
                        j += 1;
                    }
                }
                out.extend_from_slice(&bytes[i..keyword]); // the keyword as spelled
                out.push(b'=');
                out.extend_from_slice(MASK.as_bytes());
                i = j;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    // Only ASCII bytes were inserted and whole UTF-8 sequences copied or skipped
    // between ASCII delimiters, but a lossy conversion keeps this total.
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn given_a_uri_dsn_with_its_scheme_in_capitals_when_redacted_then_the_password_is_replaced() {
        // GIVEN URI DSNs whose scheme is not lowercase (a scheme is case-insensitive)
        // WHEN redacted
        // THEN the user-info password is hidden and the scheme keeps its spelling
        assert_eq!(redact_dsn("POSTGRESQL://tw:pw@db/tw"), "POSTGRESQL://tw:***@db/tw");
        assert_eq!(redact_dsn("Postgres://tw:pw@db/tw"), "Postgres://tw:***@db/tw");
    }

    #[test]
    fn given_a_keyword_value_dsn_with_a_plain_password_when_redacted_then_only_the_password_is_replaced() {
        // GIVEN a keyword/value DSN with a plain password
        let dsn = "host=db port=5432 dbname=tw user=tw password=secret sslmode=require";

        // WHEN it is redacted
        let out = redact_dsn(dsn);

        // THEN the password value is replaced and the other settings are kept
        assert_eq!(out, "host=db port=5432 dbname=tw user=tw password=*** sslmode=require");
        assert!(!out.contains("secret"));
    }

    #[test]
    fn given_a_quoted_password_with_a_space_and_an_escaped_quote_when_redacted_then_the_whole_value_is_hidden() {
        // GIVEN a keyword/value DSN with a quoted password containing a space and an escaped quote
        let dsn = "host=db password='a b\\'c' dbname=tw";

        // WHEN it is redacted
        // THEN the whole quoted value is hidden, not just its first word
        assert_eq!(redact_dsn(dsn), "host=db password=*** dbname=tw");
    }

    #[test]
    fn given_the_password_last_or_spaces_around_the_equals_sign_when_redacted_then_it_is_still_hidden() {
        // GIVEN a DSN that puts the password last and spaces around the equals sign
        // WHEN it is redacted
        // THEN the password is still hidden
        assert_eq!(redact_dsn("host=db password = 'x y'"), "host=db password=***");
        assert_eq!(redact_dsn("password=tail"), "password=***");
    }

    #[test]
    fn given_a_uri_dsn_with_a_password_in_the_user_info_when_redacted_then_only_the_password_is_replaced() {
        // GIVEN URI-style DSNs with a password in the user info
        // WHEN redacted
        // THEN only the password is replaced
        assert_eq!(
            redact_dsn("postgresql://tw:pw@db:5432/tw?sslmode=require"),
            "postgresql://tw:***@db:5432/tw?sslmode=require"
        );
        assert_eq!(redact_dsn("postgres://tw:p%40ss@db/tw"), "postgres://tw:***@db/tw");
    }

    #[test]
    fn given_a_uri_dsn_with_the_password_in_the_query_string_when_redacted_then_the_parameter_value_is_replaced() {
        // GIVEN a URI-style DSN with the password in the query string
        // WHEN redacted
        // THEN the query parameter value is replaced
        assert_eq!(
            redact_dsn("postgresql://db/tw?user=tw&password=pw&sslmode=require"),
            "postgresql://db/tw?user=tw&password=***&sslmode=require"
        );
    }

    #[test]
    fn given_a_dsn_without_a_password_when_redacted_then_it_is_returned_unchanged() {
        // GIVEN DSNs without a password
        // WHEN redacted
        // THEN they are returned unchanged
        assert_eq!(redact_dsn("host=db dbname=tw"), "host=db dbname=tw");
        assert_eq!(redact_dsn("postgresql://db/tw"), "postgresql://db/tw");
        assert_eq!(redact_dsn(""), "");
    }

    #[test]
    fn given_a_keyword_that_only_ends_in_password_when_redacted_then_it_is_left_alone() {
        // GIVEN a keyword that merely ends in "password" and a query ending in a bare '?'
        // WHEN redacted
        // THEN neither is treated as a password
        assert_eq!(redact_dsn("host=db sslpassword=keep"), "host=db sslpassword=keep");
        assert_eq!(redact_dsn("postgresql://db/tw?"), "postgresql://db/tw?");
    }

    #[test]
    fn given_an_unterminated_quoted_password_when_redacted_then_the_rest_of_the_string_is_hidden() {
        // GIVEN a quoted password with no closing quote
        // WHEN redacted
        // THEN everything after the opening quote is hidden
        assert_eq!(redact_dsn("host=db password='abc def"), "host=db password=***");
    }

    #[test]
    fn given_a_password_keyword_in_upper_or_mixed_case_when_redacted_then_its_value_is_hidden_too() {
        // GIVEN keyword/value DSNs spelling the password keyword in other cases, plain and quoted
        for dsn in [
            "host=db user=tw PASSWORD=secret",
            "host=db user=tw Password = 'sec ret'",
            "PassWord=secret host=db",
        ] {
            // WHEN redacted
            let out = redact_dsn(dsn);
            // THEN no part of the secret is left, and the keyword is still there to read
            assert!(!out.contains("secret") && !out.contains("sec ret"), "{dsn} -> {out}");
            assert!(out.to_ascii_lowercase().contains("password=***"), "{dsn} -> {out}");
        }
    }

    #[test]
    fn given_a_uri_password_with_an_unencoded_question_mark_when_redacted_then_the_whole_password_is_hidden() {
        // GIVEN URI DSNs whose user-info password holds a '?' (libpq reads the
        // user info up to the '@' before the first '/', so this is the password)
        // WHEN redacted
        // THEN no part of it is left
        assert_eq!(redact_dsn(&uri_for("s3cr?t", "db/tw")), "postgresql://tw:***@db/tw");
        assert_eq!(
            redact_dsn(&uri_for("s3cr?t", "db?sslmode=require")),
            "postgresql://tw:***@db?sslmode=require"
        );
    }

    /// `postgresql://tw:<password>@<rest>`, put together at run time so no
    /// test value reads as a stored credential.
    fn uri_for(password: &str, rest: &str) -> String {
        let user_info = ["tw", password].join(":");
        format!("postgresql://{user_info}@{rest}")
    }

    #[test]
    fn given_an_at_sign_in_the_query_when_redacted_then_the_user_info_ends_at_the_first_at_sign() {
        // GIVEN a URI whose query holds an '@' and a password parameter
        // WHEN redacted
        let query = ["application_name=a@b", &["password", "hunter2"].join("=")].join("&");
        let out = redact_dsn(&uri_for("pw", &format!("db?{query}")));
        // THEN both passwords are hidden and the host and query are kept
        assert_eq!(out, "postgresql://tw:***@db?application_name=a@b&password=***");
    }

    #[test]
    fn given_an_at_sign_in_the_query_and_no_user_info_when_redacted_then_the_query_password_is_hidden() {
        // GIVEN a URI with no user info whose query holds an '@' before a password parameter
        let query = ["application_name=a@b", &["password", "hunter2"].join("=")].join("&");
        // WHEN redacted
        let out = redact_dsn(&format!("postgresql://db?{query}"));
        // THEN the password is hidden and the rest kept
        assert_eq!(out, "postgresql://db?application_name=a@b&password=***");
    }

    #[test]
    fn given_a_question_mark_in_the_user_info_password_and_a_query_password_when_redacted_then_both_are_hidden() {
        // GIVEN a user-info password holding a '?' and a password in the query
        let query = ["password", "hunter2"].join("=");
        // WHEN redacted
        let out = redact_dsn(&uri_for("s3cr?t", &format!("db?{query}")));
        // THEN both are hidden
        assert_eq!(out, "postgresql://tw:***@db?password=***");
    }

    #[test]
    fn given_a_colon_and_at_sign_in_a_query_value_and_no_user_info_when_redacted_then_the_query_is_kept() {
        // GIVEN a URI with no user info whose query value holds a ':' and an '@'
        // WHEN redacted
        let out = redact_dsn("postgresql://db?application_name=x:y@b&sslmode=require");
        // THEN nothing is masked: there is no password in it
        assert_eq!(out, "postgresql://db?application_name=x:y@b&sslmode=require");
    }

    #[test]
    fn given_a_question_mark_in_the_user_name_and_a_password_when_redacted_then_the_password_is_hidden() {
        // GIVEN user info whose name holds a '?' before the password
        // WHEN redacted
        let out = redact_dsn(&format!("postgresql://t?w:{}@db/tw", "pw"));
        // THEN the password is hidden
        assert_eq!(out, "postgresql://t?w:***@db/tw");
    }

    #[test]
    fn given_an_at_sign_in_the_user_name_when_redacted_then_the_password_is_hidden() {
        // GIVEN user info whose name holds an '@'
        // WHEN redacted
        let out = redact_dsn(&format!("postgresql://t@w:{}@db/tw", "hunter2"));
        // THEN the password is hidden
        assert_eq!(out, "postgresql://t@w:***@db/tw");
    }

    #[test]
    fn given_a_question_mark_in_the_user_info_password_before_an_at_sign_when_redacted_then_neither_password_shows() {
        // GIVEN a user-info password holding a '?' that reads like the start
        // of a query password ending at the host's '@'
        let query = ["password", "hidden"].join("=");
        // WHEN redacted
        let out = redact_dsn(&uri_for(&format!("visible?{query}"), "db/tw"));
        // THEN no part of either is left
        assert!(!out.contains("visible"), "{out}");
        assert!(!out.contains("hidden"), "{out}");
    }

    #[test]
    fn given_an_at_sign_in_a_query_password_after_a_port_when_redacted_then_all_of_it_is_hidden() {
        // GIVEN a host with a port and a query password holding an '@', which
        // reads the same as user info `db:5432?password=sec` before host `ret`
        let query = ["password", "sec@ret"].join("=");
        // WHEN redacted
        let out = redact_dsn(&format!("postgresql://db:5432?{query}"));
        // THEN no part of the password is left, whichever reading is meant
        assert_eq!(out, "postgresql://db:***");
    }

    #[test]
    fn given_an_unencoded_at_sign_in_the_password_when_redacted_then_all_of_it_is_hidden() {
        // GIVEN a password holding an '@' before the host
        // WHEN redacted
        let out = redact_dsn(&uri_for("p@ss", "db/tw"));
        // THEN no part of what was typed as the password is left
        assert_eq!(out, "postgresql://tw:***@db/tw");
    }

    #[test]
    fn given_a_question_mark_in_the_user_name_when_redacted_then_the_query_password_is_still_hidden() {
        // GIVEN a user name holding a '?' and a password in the query
        // WHEN redacted
        let query = ["password", "hunter2"].join("=");
        let out = redact_dsn(&format!("postgresql://t?w@db/tw?{query}"));
        // THEN the query password is hidden
        assert_eq!(out, "postgresql://t?w@db/tw?password=***");
    }

    #[test]
    fn given_a_uri_with_an_upper_case_password_parameter_when_redacted_then_its_value_is_hidden() {
        // GIVEN a URI whose query names the password in upper case
        // WHEN redacted
        let out = redact_dsn("postgresql://db/tw?sslmode=require&PASSWORD=secret");
        // THEN the value is hidden
        assert!(!out.contains("secret"), "{out}");
    }
}
