//! Webhook targets: URL parsing and validation, and the outbound HTTP client
//! (port of `server/webhook_security.{hpp,cpp}`, plus the `httplib::Client`
//! call the C++ made in `notification_worker.cpp`).
//!
//! A webhook URL is admin input that makes the server open connections, so it
//! is a server-side request forgery surface. [`parse_webhook_url`] accepts only
//! plain `http://` URLs whose host is not loopback, private, link-local,
//! multicast, documentation, benchmark or otherwise internal, in any spelling
//! the system resolver would read as such an address (issue #142). The parser
//! never resolves names; like the C++ it relies on the spelling checks alone.
//!
//! [`post_json`] is the HTTP/1.1 client: plain TCP only (docs/configuration.md
//! says `http://` is all the C++ supported), no redirects, a connection, read
//! and write timeout of the same length, and a strict status line parse.

use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv6Addr, TcpStream, ToSocketAddrs};
use std::time::Duration;

const MAX_WEBHOOK_URL_BYTES: usize = 2048;

/// Where a webhook is delivered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebhookTarget {
    /// Lower-case host name or IP literal (IPv6 without brackets).
    pub host: String,
    pub port: u16,
    /// The request target: path and query, always starting with '/'.
    pub path: String,
}

impl Default for WebhookTarget {
    fn default() -> Self {
        Self {
            host: String::new(),
            port: 80,
            path: "/".to_string(),
        }
    }
}

fn is_c_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

fn has_forbidden_authority_char(value: &str) -> bool {
    value
        .bytes()
        .any(|byte| is_c_space(byte) || matches!(byte, b'/' | b'\\' | b'@'))
}

fn parse_port(text: &str) -> Option<u16> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let parsed: u32 = text.parse().ok()?;
    if (1..=65535).contains(&parsed) {
        u16::try_from(parsed).ok()
    } else {
        None
    }
}

fn parse_ipv4_literal(host: &str) -> Option<[u8; 4]> {
    let mut octets = [0u8; 4];
    let mut start = 0usize;
    for (index, slot) in octets.iter_mut().enumerate() {
        let end = if index + 1 == 4 {
            host.len()
        } else {
            start + host[start..].find('.')?
        };
        if end == start {
            return None;
        }
        let part = &host[start..end];
        if !part.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        // Issue #142: getaddrinfo() reads a leading-zero part as octal
        // ("012.0.0.1" is 10.0.0.1), so such a host is not a canonical
        // dotted quad. Returning None sends it to the numeric-host
        // check, which rejects it.
        if part.len() > 1 && part.starts_with('0') {
            return None;
        }
        *slot = part.parse().ok()?;
        start = end + 1;
    }
    if start != host.len() + 1 {
        return None;
    }
    Some(octets)
}

fn is_restricted_ipv4(ip: [u8; 4]) -> bool {
    if ip[0] == 0 || ip[0] == 10 || ip[0] == 127 {
        return true;
    }
    if ip[0] == 100 && (64..=127).contains(&ip[1]) {
        return true;
    }
    if ip[0] == 169 && ip[1] == 254 {
        return true;
    }
    if ip[0] == 172 && (16..=31).contains(&ip[1]) {
        return true;
    }
    if ip[0] == 192 && ip[1] == 168 {
        return true;
    }
    if ip[0] == 198 && (ip[1] == 18 || ip[1] == 19) {
        return true;
    }
    if ip[0] >= 224 {
        return true;
    }
    if ip[0] == 192 && ip[1] == 0 && ip[2] == 2 {
        return true;
    }
    if ip[0] == 198 && ip[1] == 51 && ip[2] == 100 {
        return true;
    }
    ip[0] == 203 && ip[1] == 0 && ip[2] == 113
}

/// Issue #142: true when the resolver would read `host` as an IPv4 address in
/// a legacy form - a single number ("2130706433", "0"), fewer than four parts
/// ("127.1"), hex ("0x7f000001") or octal - instead of as a DNS name. Mirrors
/// the WHATWG URL "ends in a number" rule: the last label (ignoring one
/// trailing dot) is all digits, or "0x" followed by hex digits. No real
/// top-level domain looks like that.
fn looks_like_numeric_ipv4_host(host: &str) -> bool {
    let view = host.strip_suffix('.').unwrap_or(host);
    let last = view.rsplit('.').next().unwrap_or(view);
    if last.is_empty() {
        return false;
    }
    if last.bytes().all(|byte| byte.is_ascii_digit()) {
        return true;
    }
    let bytes = last.as_bytes();
    bytes.len() >= 2
        && bytes[0] == b'0'
        && matches!(bytes[1], b'x' | b'X')
        && bytes[2..].iter().all(u8::is_ascii_hexdigit)
}

fn ipv4_at(bytes: &[u8; 16], offset: usize) -> [u8; 4] {
    [bytes[offset], bytes[offset + 1], bytes[offset + 2], bytes[offset + 3]]
}

fn is_restricted_ipv6_bytes(bytes: &[u8; 16]) -> bool {
    let zero_prefix = |count: usize| bytes[..count].iter().all(|&value| value == 0);

    if zero_prefix(16) {
        return true;
    }
    if zero_prefix(15) && bytes[15] == 1 {
        return true;
    }
    if (bytes[0] & 0xfe) == 0xfc {
        return true;
    }
    if bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80 {
        return true;
    }
    // Issue #142: fec0::/10 (deprecated site-local) is internal too.
    if bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0xc0 {
        return true;
    }
    if bytes[0] == 0xff {
        return true;
    }
    if bytes[0] == 0x20 && bytes[1] == 0x01 && bytes[2] == 0x0d && bytes[3] == 0xb8 {
        return true;
    }
    if bytes[0] == 0x20
        && bytes[1] == 0x01
        && bytes[2] == 0x00
        && bytes[3] == 0x02
        && bytes[4] == 0x00
        && bytes[5] == 0x00
    {
        return true;
    }

    // Issue #142: forms that embed or translate to an IPv4 address.
    // ::a.b.c.d (deprecated IPv4-compatible, ::/96) - never a public target.
    if zero_prefix(12) {
        return true;
    }
    // ::ffff:0:a.b.c.d (IPv4-translated, ::ffff:0:0/96).
    if zero_prefix(8) && bytes[8] == 0xff && bytes[9] == 0xff && bytes[10] == 0 && bytes[11] == 0 {
        return true;
    }
    // 100::/64 (discard-only).
    if bytes[0] == 0x01 && bytes[1] == 0x00 && bytes[2..8].iter().all(|&value| value == 0) {
        return true;
    }
    // 64:ff9b::/96 (NAT64 well-known prefix): check the embedded IPv4.
    if bytes[0] == 0x00 && bytes[1] == 0x64 && bytes[2] == 0xff && bytes[3] == 0x9b {
        let well_known = bytes[4..12].iter().all(|&value| value == 0);
        // 64:ff9b:1::/48 is the local-use NAT64 prefix: always internal.
        if !well_known {
            return bytes[4] == 0x00 && bytes[5] == 0x01;
        }
        return is_restricted_ipv4(ipv4_at(bytes, 12));
    }
    // 2002::/16 (6to4): the IPv4 address sits in bytes 2-5.
    if bytes[0] == 0x20 && bytes[1] == 0x02 {
        return is_restricted_ipv4(ipv4_at(bytes, 2));
    }

    let ipv4_mapped = zero_prefix(10) && bytes[10] == 0xff && bytes[11] == 0xff;
    if ipv4_mapped {
        return is_restricted_ipv4(ipv4_at(bytes, 12));
    }

    false
}

fn is_restricted_ipv6_literal(host: &str) -> bool {
    match host.parse::<Ipv6Addr>() {
        Ok(address) => is_restricted_ipv6_bytes(&address.octets()),
        Err(_) => true,
    }
}

/// True for an address a webhook must never reach: the same ranges
/// [`parse_webhook_url`] refuses in literals. Exposed for callers that hold an
/// already resolved address.
pub fn is_restricted_ip(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => is_restricted_ipv4(v4.octets()),
        IpAddr::V6(v6) => is_restricted_ipv6_bytes(&v6.octets()),
    }
}

fn is_restricted_hostname(host: &str) -> bool {
    host == "localhost" || host == "localhost." || host.ends_with(".localhost") || host.ends_with(".localhost.")
}

fn is_restricted_host(host: &str) -> bool {
    if let Some(ipv4) = parse_ipv4_literal(host) {
        return is_restricted_ipv4(ipv4);
    }
    if host.contains(':') {
        return is_restricted_ipv6_literal(host);
    }
    // Issue #142: any other numeric form is not a canonical dotted quad
    // and getaddrinfo() would still read it as IPv4; reject it.
    if looks_like_numeric_ipv4_host(host) {
        return true;
    }
    is_restricted_hostname(host)
}

fn valid_hostname_shape(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || has_forbidden_authority_char(host) {
        return false;
    }
    host.bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b':'))
}

fn parse_authority(authority: &str, path: String) -> Option<WebhookTarget> {
    if authority.is_empty() || has_forbidden_authority_char(authority) {
        return None;
    }

    let mut target = WebhookTarget {
        path,
        ..WebhookTarget::default()
    };

    if authority.starts_with('[') {
        let close = authority.find(']')?;
        target.host = authority[1..close].to_ascii_lowercase();
        if close + 1 < authority.len() {
            if authority.as_bytes()[close + 1] != b':' {
                return None;
            }
            target.port = parse_port(&authority[close + 2..])?;
        }
    } else {
        let first_colon = authority.find(':');
        let last_colon = authority.rfind(':');
        if first_colon != last_colon {
            return None;
        }
        match last_colon {
            Some(colon) => {
                target.host = authority[..colon].to_ascii_lowercase();
                target.port = parse_port(&authority[colon + 1..])?;
            }
            None => target.host = authority.to_ascii_lowercase(),
        }
    }

    if !valid_hostname_shape(&target.host) || is_restricted_host(&target.host) {
        return None;
    }
    Some(target)
}

/// Parses an `http://` webhook URL into its target, or `None` when the URL is
/// empty, longer than 2048 bytes, not plain `http://`, malformed, carries
/// userinfo, or points at a restricted address.
pub fn parse_webhook_url(url: &str) -> Option<WebhookTarget> {
    const PREFIX: &str = "http://";
    if url.is_empty() || url.len() > MAX_WEBHOOK_URL_BYTES || !url.starts_with(PREFIX) {
        return None;
    }

    let rest = &url[PREFIX.len()..];
    let path_start = rest.find(['/', '?', '#']);
    let authority = &rest[..path_start.unwrap_or(rest.len())];
    let path = match path_start {
        None => "/".to_string(),
        Some(start) if rest.as_bytes()[start] == b'/' => rest[start..].to_string(),
        Some(start) => format!("/{}", &rest[start..]),
    };

    parse_authority(authority, path)
}

// ── Outbound HTTP/1.1 client ─────────────────────────────────────────────────

/// The value of the `Host` header for `host`:`port` on plain HTTP: an IPv6
/// literal is bracketed, and the port is left out when it is the default 80.
pub fn host_header_value(host: &str, port: u16) -> String {
    let name = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    if port == 80 { name } else { format!("{name}:{port}") }
}

/// A longer status line is treated as no response.
const MAX_STATUS_LINE_BYTES: usize = 8192;

fn connect(host: &str, port: u16, timeout: Duration) -> io::Result<TcpStream> {
    let mut last_error = io::Error::new(io::ErrorKind::NotFound, "no address");
    for address in (host, port).to_socket_addrs()? {
        match TcpStream::connect_timeout(&address, timeout) {
            Ok(stream) => return Ok(stream),
            Err(error) => last_error = error,
        }
    }
    Err(last_error)
}

/// Parses `HTTP/1.0 200 OK` strictly: the version is 1.0 or 1.1, then one
/// space and exactly three digits, then the end of the line or a space.
pub fn parse_status_line(line: &str) -> Option<i32> {
    let line = line.strip_suffix('\n').unwrap_or(line);
    let line = line.strip_suffix('\r').unwrap_or(line);
    let rest = line
        .strip_prefix("HTTP/1.1 ")
        .or_else(|| line.strip_prefix("HTTP/1.0 "))?;
    let digits = rest.get(..3)?;
    if !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    match rest.as_bytes().get(3) {
        None | Some(b' ') => digits.parse().ok(),
        Some(_) => None,
    }
}

fn read_status(stream: &mut TcpStream, deadline_per_read: Duration) -> Option<i32> {
    stream.set_read_timeout(Some(deadline_per_read)).ok()?;
    let mut head: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 1024];
    // The status line is complete at the first LF; the rest of the response is
    // not needed, the connection is closed afterwards.
    loop {
        if let Some(end) = head.iter().position(|&byte| byte == b'\n') {
            let line = std::str::from_utf8(&head[..=end]).ok()?;
            return parse_status_line(line);
        }
        if head.len() > MAX_STATUS_LINE_BYTES {
            return None;
        }
        match stream.read(&mut chunk) {
            Ok(0) => return None,
            Ok(count) => head.extend_from_slice(&chunk[..count]),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return None,
        }
    }
}

/// POSTs `body` as `application/json` to `target` and returns the HTTP status,
/// or `None` when no valid response arrived (the name did not resolve, no
/// connection, a timeout, a malformed status line). Redirects are not
/// followed: a 3xx status is returned as it is. `timeout` bounds the
/// connection and each read and write, as `httplib::Client` did.
pub fn post_json(target: &WebhookTarget, body: &str, timeout: Duration) -> Option<i32> {
    let timeout = timeout.max(Duration::from_millis(1));
    let mut stream = connect(&target.host, target.port, timeout).ok()?;
    stream.set_write_timeout(Some(timeout)).ok()?;
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nAccept: */*\r\nUser-Agent: TheWatcherServer\r\n\
         Content-Type: application/json\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n",
        path = target.path,
        host = host_header_value(&target.host, target.port),
        length = body.len(),
    );
    stream.write_all(request.as_bytes()).ok()?;
    stream.write_all(body.as_bytes()).ok()?;
    stream.flush().ok()?;
    let status = read_status(&mut stream, timeout);
    // Best effort: the peer may already have closed the connection.
    let _ = stream.shutdown(std::net::Shutdown::Both);
    status
}

/// Webhook URLs usually carry a secret in the path or query, so only a global
/// admin sees or changes them, and logs show only this masked form. The mask
/// keeps scheme and host (and port) and drops credentials, path and query:
/// "https://hooks.slack.com/…". An empty URL
/// stays empty.
pub fn mask_webhook_url(url: &str) -> String {
    if url.is_empty() {
        return String::new();
    }
    let Some(scheme_end) = url.find("://") else {
        return "\u{2026}".to_string();
    };
    let authority_start = scheme_end + 3;
    let authority_end = url[authority_start..]
        .find(['/', '?', '#'])
        .map_or(url.len(), |offset| authority_start + offset);
    let mut authority = &url[authority_start..authority_end];
    if let Some(at) = authority.rfind('@') {
        authority = &authority[at + 1..];
    }
    format!("{}{authority}/\u{2026}", &url[..authority_start])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn given_webhook_urls_when_masked_then_credentials_path_and_query_are_dropped() {
        // GIVEN urls with credentials, a path and a query
        // WHEN they are masked
        // THEN scheme, host and port stay
        assert_eq!(
            mask_webhook_url("https://user:pw@hooks.slack.com:8443/services/T0/B0?x=1"),
            "https://hooks.slack.com:8443/\u{2026}"
        );
        assert_eq!(mask_webhook_url(""), "");
        assert_eq!(mask_webhook_url("not a url"), "\u{2026}");
    }
}
