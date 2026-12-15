//! Browser origin rules: CORS response headers and the refusal of unsafe
//! cross-origin requests (`allows_browser_origin`, `apply_browser_origin_headers`
//! and `rejects_unsafe_browser_origin` of `server/api.cpp`).

use crate::access::{SESSION_USER_HEADER, TENANT_HEADER};
use std::net::Ipv4Addr;

use super::request::Request;
use super::response::Response;

/// C `isspace` in the C locale: space, \t, \n, \v, \f, \r.
fn is_c_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | 0x0B | 0x0C | b'\r')
}

fn contains_forbidden_authority_char(authority: &str) -> bool {
    authority
        .bytes()
        .any(|byte| is_c_space(byte) || matches!(byte, b'/' | b'\\' | b'@'))
}

fn trim_ascii(value: &str) -> &str {
    let bytes = value.as_bytes();
    let start = bytes.iter().position(|b| !is_c_space(*b)).unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|b| !is_c_space(*b))
        .map_or(start, |last| last + 1);
    &value[start..end]
}

fn parse_port(text: &str) -> Option<u16> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let parsed: u32 = text.parse().ok()?;
    if (1..=65535).contains(&parsed) {
        u16::try_from(parsed).ok()
    } else {
        None
    }
}

fn default_port_for_scheme(scheme: &str) -> Option<u16> {
    match scheme {
        "http" => Some(80),
        "https" => Some(443),
        _ => None,
    }
}

struct AuthorityParts {
    host: String,
    port: u16,
    has_port: bool,
}

struct OriginParts {
    scheme: String,
    host: String,
    port: u16,
}

fn parse_authority(authority: &str) -> Option<AuthorityParts> {
    if authority.is_empty() || contains_forbidden_authority_char(authority) {
        return None;
    }
    if authority.starts_with('[') {
        let close = authority.find(']')?;
        let host = authority[1..close].to_ascii_lowercase();
        if host.is_empty() {
            return None;
        }
        let mut parsed = AuthorityParts {
            host,
            port: 0,
            has_port: false,
        };
        if close + 1 < authority.len() {
            let rest = &authority[close + 1..];
            let port_text = rest.strip_prefix(':')?;
            parsed.port = parse_port(port_text)?;
            parsed.has_port = true;
        }
        return Some(parsed);
    }

    let first_colon = authority.find(':');
    let last_colon = authority.rfind(':');
    if first_colon != last_colon {
        return None;
    }
    let host = match first_colon {
        Some(colon) => &authority[..colon],
        None => authority,
    };
    if host.is_empty() {
        return None;
    }
    let mut parsed = AuthorityParts {
        host: host.to_ascii_lowercase(),
        port: 0,
        has_port: false,
    };
    if let Some(colon) = first_colon {
        parsed.port = parse_port(&authority[colon + 1..])?;
        parsed.has_port = true;
    }
    Some(parsed)
}

fn parse_origin(origin: &str) -> Option<OriginParts> {
    let scheme_end = origin.find("://")?;
    let scheme = origin[..scheme_end].to_ascii_lowercase();
    let default_port = default_port_for_scheme(&scheme)?;
    let authority_start = scheme_end + 3;
    let authority_end = origin[authority_start..]
        .find(['/', '?', '#'])
        .map_or(origin.len(), |offset| authority_start + offset);
    let authority = parse_authority(&origin[authority_start..authority_end])?;
    Some(OriginParts {
        scheme,
        host: authority.host,
        port: if authority.has_port {
            authority.port
        } else {
            default_port
        },
    })
}

fn request_scheme(request: &Request) -> Option<String> {
    let forwarded = request.header("X-Forwarded-Proto");
    if forwarded.is_empty() {
        return Some("http".to_string());
    }
    let first = forwarded.split(',').next().unwrap_or("");
    let first = trim_ascii(first).to_ascii_lowercase();
    if first == "http" || first == "https" {
        Some(first)
    } else {
        None
    }
}

fn request_origin(request: &Request) -> Option<OriginParts> {
    let scheme = request_scheme(request)?;
    let authority = parse_authority(request.header("Host"))?;
    let default_port = default_port_for_scheme(&scheme)?;
    Some(OriginParts {
        scheme,
        host: authority.host,
        port: if authority.has_port {
            authority.port
        } else {
            default_port
        },
    })
}

/// Issue #164: 127.0.0.0/8 is matched as a parsed IPv4 address. A string
/// prefix test also matched DNS names such as "127.attacker.example".
pub(crate) fn is_loopback_host(host: &str) -> bool {
    if host == "localhost" || host == "localhost." || host == "::1" {
        return true;
    }
    host.parse::<Ipv4Addr>().is_ok_and(|address| address.octets()[0] == 127)
}

fn allows_browser_origin(request: &Request, origin: &str) -> bool {
    let (Some(request_parts), Some(api_parts)) = (parse_origin(origin), request_origin(request)) else {
        return false;
    };
    let same_origin = request_parts.scheme == api_parts.scheme
        && request_parts.host == api_parts.host
        && request_parts.port == api_parts.port;
    let loopback_dashboard = request_parts.scheme == api_parts.scheme
        && is_loopback_host(&request_parts.host)
        && is_loopback_host(&api_parts.host);
    same_origin || loopback_dashboard
}

/// Adds the CORS headers when the request's Origin is the API's own origin or
/// a loopback dashboard talking to a loopback API.
pub(crate) fn apply_browser_origin_headers(request: &Request, response: &mut Response) {
    let origin = request.header("Origin");
    if origin.is_empty() || !allows_browser_origin(request, origin) {
        return;
    }
    response.set_header("Access-Control-Allow-Origin", origin);
    response.set_header("Access-Control-Allow-Credentials", "true");
    // The tenant header names the tenant a global user is viewing (ADR-0018);
    // the session user header, the user an action's step was made for.
    response.set_header(
        "Access-Control-Allow-Headers",
        &format!("Content-Type, {TENANT_HEADER}, {SESSION_USER_HEADER}"),
    );
    response.set_header("Access-Control-Allow-Methods", "GET,POST,PUT,DELETE,OPTIONS");
    response.set_header("Vary", "Origin");
}

fn is_unsafe_method(method: &str) -> bool {
    matches!(method, "POST" | "PUT" | "PATCH" | "DELETE")
}

/// True when a state-changing request carries an Origin (or, without one, a
/// Referer) that is not allowed to call the API from a browser.
pub(crate) fn rejects_unsafe_browser_origin(request: &Request) -> bool {
    if !is_unsafe_method(&request.method) {
        return false;
    }
    let mut origin = request.header("Origin");
    if origin.is_empty() {
        origin = request.header("Referer");
    }
    if origin.is_empty() {
        return false;
    }
    !allows_browser_origin(request, origin)
}
