//! Runbook links attached to alerts (port of `server/runbook.{hpp,cpp}`):
//! URL validation (#11) and resolution (#53).

use std::net::Ipv6Addr;

use crate::store::{Store, StoreResult};

const MAX_URL_BYTES: usize = 2048;

fn is_hex(byte: u8) -> bool {
    byte.is_ascii_hexdigit()
}

/// RFC 3986 reg-name: unreserved characters, sub-delimiters and %XX escapes.
fn is_valid_reg_name(host: &[u8]) -> bool {
    if host.is_empty() {
        return false;
    }
    let mut i = 0;
    while i < host.len() {
        let byte = host[i];
        if byte.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=".contains(&byte) {
            i += 1;
            continue;
        }
        if byte == b'%' && i + 2 < host.len() && is_hex(host[i + 1]) && is_hex(host[i + 2]) {
            i += 3;
            continue;
        }
        return false;
    }
    true
}

/// The inside of "[...]": an IPv6 address in any text form `Ipv6Addr` reads
/// (compressed, full, IPv4-embedded). A string of hex digits, colons and dots
/// that is no address (`[::::]`, `[dead:beef]`) would make a dead link.
fn is_valid_ipv6_literal(literal: &[u8]) -> bool {
    std::str::from_utf8(literal).is_ok_and(|text| text.parse::<Ipv6Addr>().is_ok())
}

/// One to five digits, 1..65535.
fn is_valid_port(port: &[u8]) -> bool {
    if port.is_empty() || port.len() > 5 || !port.iter().all(u8::is_ascii_digit) {
        return false;
    }
    let value = port.iter().fold(0u32, |acc, digit| acc * 10 + u32::from(digit - b'0'));
    (1..=65535).contains(&value)
}

/// authority = host [ ":" port ]; userinfo is not allowed.
fn is_valid_authority(authority: &[u8]) -> bool {
    if authority.is_empty() || authority.contains(&b'@') {
        return false;
    }
    if authority[0] == b'[' {
        let Some(close) = authority.iter().position(|&byte| byte == b']') else {
            return false;
        };
        if !is_valid_ipv6_literal(&authority[1..close]) {
            return false;
        }
        let rest = &authority[close + 1..];
        return rest.is_empty() || (rest[0] == b':' && is_valid_port(&rest[1..]));
    }
    match authority.iter().rposition(|&byte| byte == b':') {
        None => is_valid_reg_name(authority),
        Some(colon) => is_valid_reg_name(&authority[..colon]) && is_valid_port(&authority[colon + 1..]),
    }
}

/// True for an absolute http or https URL (scheme, "//", then a host with an
/// optional port and no userinfo) with no whitespace or control characters, at
/// most 2048 bytes. Rejects javascript:, data:, file: and
/// every other scheme, because runbook URLs are rendered as links and sent to
/// webhooks.
pub fn is_valid_runbook_url(url: &str) -> bool {
    if url.is_empty() || url.len() > MAX_URL_BYTES {
        return false;
    }
    // Whitespace, control characters and DEL never belong in a URL we render or forward.
    if url.bytes().any(|byte| byte <= 0x20 || byte == 0x7f) {
        return false;
    }

    // scheme ":" "//" authority [ path / query / fragment ]. Plain http is
    // allowed on purpose: runbooks often live on internal wikis, and the server
    // never fetches the URL, it only stores, renders and forwards it.
    let Some(colon) = url.find(':') else {
        return false;
    };
    let scheme = &url[..colon];
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return false;
    }
    let Some(after_slashes) = url[colon + 1..].strip_prefix("//") else {
        return false;
    };
    let authority_end = after_slashes.find(['/', '?', '#']).unwrap_or(after_slashes.len());
    is_valid_authority(&after_slashes.as_bytes()[..authority_end])
}

/// The runbook link to attach to an alert for `agent_id` / `indicator` / `status`,
/// or an empty string. Precedence, first match wins:
///   1. this agent's runbook for the exact indicator ("disk:/")
///   2. this agent's runbook for the indicator kind ("disk")
///   3. this agent's wildcard runbook ("*")
///   4. a global runbook for the exact indicator, 5. for the kind, 6. the global wildcard
///
/// A stored URL that is not valid is skipped and the next match is used.
pub fn resolve_runbook_url(store: &dyn Store, agent_id: &str, indicator: &str, status: &str) -> StoreResult<String> {
    // Candidates come best first; the first one with a valid URL wins, so an
    // invalid stored URL (an old database) never hides a usable fallback.
    Ok(store
        .get_runbook_candidates(agent_id, indicator, status)?
        .into_iter()
        .find(|runbook| is_valid_runbook_url(&runbook.url))
        .map(|runbook| runbook.url)
        .unwrap_or_default())
}
