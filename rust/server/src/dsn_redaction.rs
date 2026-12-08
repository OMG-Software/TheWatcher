//! Passwords out of PostgreSQL connection strings (port of
//! `server/dsn_redaction.hpp`).

const MASK: &str = "***";

/// Returns `dsn` with every password value replaced by "***", so the result is
/// safe to write to a log. Handles libpq keyword/value strings (plain, quoted
/// with backslash escapes, optional spaces around '=') and URIs (user info and
/// the "password" query parameter).
pub fn redact_dsn(dsn: &str) -> String {
    if dsn.starts_with("postgresql://") || dsn.starts_with("postgres://") {
        return redact_uri(dsn);
    }
    redact_keyword_value(dsn)
}

fn redact_uri(dsn: &str) -> String {
    let mut out = dsn.to_string();
    let authority_start = out.find("://").map_or(0, |at| at + 3);
    let authority_end = out[authority_start..].find(['/', '?']).map(|end| authority_start + end);
    let search_end = authority_end.unwrap_or(out.len());
    if let Some(at) = out[..search_end].rfind('@')
        && at >= authority_start
        && let Some(colon) = out[authority_start..].find(':').map(|c| authority_start + c)
        && colon < at
    {
        out.replace_range(colon + 1..at, MASK);
    }
    // "?password=..." or "&password=..." query parameters.
    let mut pos = out.find('?');
    while let Some(separator) = pos {
        let key = separator + 1;
        if out[key..].starts_with("password=") {
            let value_start = key + "password=".len();
            let value_end = out[value_start..].find('&').map_or(out.len(), |end| value_start + end);
            out.replace_range(value_start..value_end, MASK);
        }
        pos = out[key..].find('&').map(|next| key + next);
    }
    out
}

fn redact_keyword_value(dsn: &str) -> String {
    let bytes = dsn.as_bytes();
    let is_space = |b: u8| b.is_ascii_whitespace() || b == b'\x0b';
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        // A keyword starts the string or follows whitespace.
        let token_start = i == 0 || is_space(bytes[i - 1]);
        if token_start && bytes[i..].starts_with(b"password") {
            let mut j = i + "password".len();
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
                out.extend_from_slice(b"password=");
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
