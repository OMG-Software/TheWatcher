//! Webhook targets: URL parsing and validation, and the outbound HTTP client
//! (port of `server/webhook_security.{hpp,cpp}`, plus the `httplib::Client`
//! call the C++ made in `notification_worker.cpp`).
//!
//! A webhook URL is admin input that makes the server open connections, so it
//! is a server-side request forgery surface. [`parse_webhook_url`] accepts only
//! plain `http://` URLs whose host is not loopback, private, link-local,
//! multicast, documentation, benchmark or otherwise internal, in any spelling
//! the system resolver would read as such an address (issue #142). The parser
//! never resolves names. The C++ server relied on those spelling checks
//! alone, so a name whose DNS record pointed at an internal address reached
//! it; here the client drops every restricted address a name resolves to
//! before connecting (ADR-0015).
//!
//! [`post_json`] is the HTTP/1.1 client: plain TCP only (docs/configuration.md
//! says `http://` is all the C++ supported), no redirects, one timeout for
//! resolving and connecting together and the same length for each read and
//! write, a request target encoded as cpp-httplib's `encode_request_target`
//! did ([`encode_request_target`]), and a strict status line parse.

use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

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
    // 192.0.0.0/24: IETF protocol assignments (DS-Lite, NAT64 discovery and
    // the like), never a public service.
    if ip[0] == 192 && ip[1] == 0 && ip[2] == 0 {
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
    // 2001::/32 (Teredo): a tunnel to an IPv4 address that cannot be checked.
    if bytes[0] == 0x20 && bytes[1] == 0x01 && bytes[2] == 0x00 && bytes[3] == 0x00 {
        return true;
    }
    // 3fff::/20 (documentation, RFC 9637), as 2001:db8::/32.
    if bytes[0] == 0x3f && bytes[1] == 0xff && (bytes[2] & 0xf0) == 0x00 {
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
/// [`parse_webhook_url`] refuses in literals. Every address a webhook's host
/// name resolves to is checked with it before connecting (ADR-0015).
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

/// Resolves `host` and connects to the first of its permitted addresses that
/// accepts, all before `deadline`: name resolution and every connection
/// attempt share the request's one budget, so a slow resolver or a name with
/// many unreachable addresses cannot hold the notification worker for longer
/// than one attempt's timeout. cpp-httplib, as the C++ server built it, waited
/// for the resolver without a limit and gave each address the whole timeout.
///
/// A name reaches only the addresses [`permitted_addresses`] keeps
/// (ADR-0015), checked on the very addresses connected to, so a name that
/// resolves differently from one lookup to the next cannot slip past. An IP
/// literal is used as it is: [`parse_webhook_url`], which builds every target
/// the server sends to, has already refused a restricted one.
fn connect(host: &str, port: u16, deadline: Instant) -> io::Result<TcpStream> {
    let addresses = match host.parse::<IpAddr>() {
        Ok(ip) => vec![SocketAddr::new(ip, port)],
        Err(_) => {
            let query = (host.to_string(), port);
            let timeout = deadline.saturating_duration_since(Instant::now());
            let resolved = resolve_within(&LOOKUPS, timeout, move || {
                query.to_socket_addrs().map(Iterator::collect)
            })?;
            permitted_addresses(host, resolved)?
        }
    };
    connect_before(&addresses, deadline)
}

/// The addresses `host` resolved to that a webhook may reach, in the
/// resolver's order: every one [`is_restricted_ip`] matches is dropped, so a
/// name whose DNS record points at loopback, a private network or the cloud
/// metadata address cannot reach what the URL check refuses as a literal.
/// Fails, and logs a warning naming the host, when the resolver answered and
/// none of its addresses is left. An empty answer stays empty.
fn permitted_addresses(host: &str, resolved: Vec<SocketAddr>) -> io::Result<Vec<SocketAddr>> {
    let answered = !resolved.is_empty();
    let permitted: Vec<SocketAddr> = resolved
        .into_iter()
        .filter(|address| !is_restricted_ip(address.ip()))
        .collect();
    if answered && permitted.is_empty() {
        log::warn!("Webhook not sent: {host} resolves only to restricted addresses");
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{host} resolves only to restricted addresses"),
        ));
    }
    Ok(permitted)
}

/// How many webhook name lookups may run at once. A lookup's thread lives
/// until the system resolver answers, which can be long after the delivery
/// stopped waiting for it; with a resolver that hangs, every delivery attempt
/// would leave one more thread behind. The notification worker resolves one
/// name at a time and "send report now" adds one per request, so only a
/// resolver that is not answering fills these.
const MAX_LOOKUPS: usize = 4;

/// The slots every webhook lookup takes one of.
static LOOKUPS: LookupSlots = LookupSlots::new(MAX_LOOKUPS);

/// Counts the lookups whose threads are still running, up to a limit.
struct LookupSlots {
    running: AtomicUsize,
    limit: usize,
}

impl LookupSlots {
    const fn new(limit: usize) -> Self {
        Self {
            running: AtomicUsize::new(0),
            limit,
        }
    }

    /// A slot for one more lookup, or `None` when `limit` are still running.
    fn take(&'static self) -> Option<LookupSlot> {
        // A compare-and-swap loop rather than `fetch_update`, which current
        // compilers deprecate while the oldest supported one (rust-version)
        // has no `try_update` yet.
        let mut running = self.running.load(Ordering::Acquire);
        loop {
            if running >= self.limit {
                return None;
            }
            match self
                .running
                .compare_exchange_weak(running, running + 1, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Some(LookupSlot { slots: self }),
                Err(now) => running = now,
            }
        }
    }

    #[cfg(test)]
    fn running(&self) -> usize {
        self.running.load(Ordering::Acquire)
    }
}

/// One running lookup. Its thread owns it, so the slot is given back when
/// the resolver has answered, not when the delivery stops waiting.
struct LookupSlot {
    slots: &'static LookupSlots,
}

impl Drop for LookupSlot {
    fn drop(&mut self) {
        self.slots.running.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Runs `resolve` on a thread of its own and waits at most `timeout` for its
/// answer. The system resolver cannot be cancelled, so after a timeout the
/// thread finishes on its own and its answer is dropped. Each thread holds
/// one of `slots` until `resolve` returns; when they are all taken nothing
/// is started and the lookup fails at once (`ResourceBusy`), so lookups the
/// resolver never answers cannot pile up threads.
fn resolve_within<F>(slots: &'static LookupSlots, timeout: Duration, resolve: F) -> io::Result<Vec<SocketAddr>>
where
    F: FnOnce() -> io::Result<Vec<SocketAddr>> + Send + 'static,
{
    let Some(slot) = slots.take() else {
        log::warn!(
            "Webhook not sent: {} earlier name lookups are still waiting for the resolver",
            slots.limit
        );
        return Err(io::Error::new(
            io::ErrorKind::ResourceBusy,
            "too many name lookups still waiting for the resolver",
        ));
    };
    let (sender, receiver) = mpsc::sync_channel(1);
    std::thread::Builder::new()
        .name("webhook-resolver".to_string())
        .spawn(move || {
            let _slot = slot;
            // Fails only when the wait below has already given up.
            let _ = sender.send(resolve());
        })?;
    match receiver.recv_timeout(timeout) {
        Ok(addresses) => addresses,
        Err(mpsc::RecvTimeoutError::Timeout) => {
            Err(io::Error::new(io::ErrorKind::TimedOut, "name resolution timed out"))
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => Err(io::Error::other("name resolution stopped")),
    }
}

/// Tries each address in turn, each with what is left of the time before
/// `deadline`.
fn connect_before(addresses: &[SocketAddr], deadline: Instant) -> io::Result<TcpStream> {
    let mut last_error = io::Error::new(io::ErrorKind::NotFound, "no address");
    for address in addresses {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "connection timed out"));
        }
        match TcpStream::connect_timeout(address, remaining) {
            Ok(stream) => return Ok(stream),
            Err(error) => last_error = error,
        }
    }
    Err(last_error)
}

const HEX_DIGITS: &[u8; 16] = b"0123456789ABCDEF";

fn push_percent_encoded(out: &mut String, byte: u8) {
    out.push('%');
    out.push(char::from(HEX_DIGITS[usize::from(byte >> 4)]));
    out.push(char::from(HEX_DIGITS[usize::from(byte & 0x0f)]));
}

/// The request target that goes on the request line, built from a target's
/// path as cpp-httplib 0.63 (`encode_request_target`) built it for the C++
/// server: the fragment is dropped, since it belongs to the client (RFC 9110
/// section 7.1); the path is percent-encoded wherever a request line cannot
/// carry the byte as it is (controls, CR and LF among them, and non-ASCII
/// bytes) and for httplib's few other characters (space, `+ ' , ;`); and each
/// `key=value` pair of the query is decoded and encoded again. So no byte of a
/// configured URL can end the request line early or add a header.
pub fn encode_request_target(path: &str) -> String {
    let target = path.split('#').next().unwrap_or_default();
    let (path_part, query) = match target.split_once('?') {
        Some((path_part, query)) => (path_part, query),
        None => (target, ""),
    };
    let mut encoded = encode_path(path_part.as_bytes());
    let query = normalize_query(query.as_bytes());
    if !query.is_empty() {
        encoded.push('?');
        encoded.push_str(&query);
    }
    encoded
}

/// httplib's `encode_path`. Like it, stops at a NUL byte.
fn encode_path(path: &[u8]) -> String {
    let mut out = String::with_capacity(path.len());
    for &byte in path.iter().take_while(|&&byte| byte != 0) {
        match byte {
            b' ' => out.push_str("%20"),
            b'+' => out.push_str("%2B"),
            b'\'' => out.push_str("%27"),
            b',' => out.push_str("%2C"),
            b';' => out.push_str("%3B"),
            byte if !(0x20..0x7f).contains(&byte) => push_percent_encoded(&mut out, byte),
            byte => out.push(char::from(byte)),
        }
    }
    out
}

/// httplib's `normalize_query_string`: the `&`-separated pairs, each trimmed
/// of spaces and tabs, without empty ones or ones with an empty key, decoded
/// and encoded again in their order. A pair keeps its `=` even when its value
/// is empty, and gets none when it had none.
fn normalize_query(query: &[u8]) -> String {
    let mut out = String::new();
    for pair in query.split(|&byte| byte == b'&') {
        let pair = trim_space_or_tab(pair);
        let (key, value, has_equals) = match pair.iter().position(|&byte| byte == b'=') {
            Some(equals) => (&pair[..equals], &pair[equals + 1..], true),
            None => (pair, &pair[pair.len()..], false),
        };
        if key.is_empty() {
            continue;
        }
        if !out.is_empty() {
            out.push('&');
        }
        encode_query_component(&decode_query_component(key), &mut out);
        if has_equals {
            out.push('=');
            encode_query_component(&decode_query_component(value), &mut out);
        }
    }
    out
}

/// httplib's `trim`: only spaces and tabs.
fn trim_space_or_tab(bytes: &[u8]) -> &[u8] {
    let is_blank = |byte: &u8| *byte == b' ' || *byte == b'\t';
    let start = bytes.iter().position(|byte| !is_blank(byte)).unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|byte| !is_blank(byte))
        .map_or(start, |last| last + 1);
    &bytes[start..end]
}

/// httplib's `decode_query_component` with `plus_as_space`: `%XX` becomes the
/// byte (a `%` without two hex digits after it stays), `+` becomes a space.
fn decode_query_component(component: &[u8]) -> Vec<u8> {
    let hex = |byte: u8| char::from(byte).to_digit(16).and_then(|digit| u8::try_from(digit).ok());
    let mut out = Vec::with_capacity(component.len());
    let mut index = 0;
    while index < component.len() {
        let byte = component[index];
        if byte == b'%'
            && index + 2 < component.len()
            && let (Some(high), Some(low)) = (hex(component[index + 1]), hex(component[index + 2]))
        {
            out.push(high * 16 + low);
            index += 3;
            continue;
        }
        out.push(if byte == b'+' { b' ' } else { byte });
        index += 1;
    }
    out
}

/// httplib's `encode_query_component` with `space_as_plus`: unreserved
/// characters and the sub-delimiters a query may hold stay, a space becomes
/// `+`, and every other byte is percent-encoded.
fn encode_query_component(component: &[u8], out: &mut String) {
    for &byte in component {
        match byte {
            b' ' => out.push('+'),
            byte if byte.is_ascii_alphanumeric() => out.push(char::from(byte)),
            b'-' | b'.' | b'_' | b'~' | b'!' | b'$' | b'\'' | b'(' | b')' | b'*' | b',' | b';' | b':' | b'@' | b'/'
            | b'?' => out.push(char::from(byte)),
            byte => push_percent_encoded(out, byte),
        }
    }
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

/// The time left before `deadline`, or `None` once it has passed.
fn time_left(deadline: Instant) -> Option<Duration> {
    Some(deadline.saturating_duration_since(Instant::now())).filter(|left| !left.is_zero())
}

/// Writes all of `bytes` before `deadline`: each write may block only for the
/// time that is left.
fn write_before(stream: &mut TcpStream, mut bytes: &[u8], deadline: Instant) -> Option<()> {
    while !bytes.is_empty() {
        stream.set_write_timeout(Some(time_left(deadline)?)).ok()?;
        match stream.write(bytes) {
            Ok(0) => return None,
            Ok(count) => bytes = &bytes[count..],
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return None,
        }
    }
    Some(())
}

/// Reads the status line before `deadline`: each read may block only for the
/// time that is left, so a receiver that sends a byte at a time cannot keep
/// the request going.
fn read_status(stream: &mut TcpStream, deadline: Instant) -> Option<i32> {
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
        stream.set_read_timeout(Some(time_left(deadline)?)).ok()?;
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
/// followed: a 3xx status is returned as it is. `timeout` bounds the whole
/// request: name resolution, connecting, sending and reading the status line
/// share it. `httplib::Client` bounded the connection and then each read and
/// write on its own, so a receiver sending a byte at a time could hold it for
/// as long as it liked. The path goes on the request line through
/// [`encode_request_target`].
pub fn post_json(target: &WebhookTarget, body: &str, timeout: Duration) -> Option<i32> {
    let deadline = Instant::now() + timeout.max(Duration::from_millis(1));
    let mut stream = connect(&target.host, target.port, deadline).ok()?;
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nAccept: */*\r\nUser-Agent: TheWatcherServer\r\n\
         Content-Type: application/json\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n",
        path = encode_request_target(&target.path),
        host = host_header_value(&target.host, target.port),
        length = body.len(),
    );
    write_before(&mut stream, request.as_bytes(), deadline)?;
    write_before(&mut stream, body.as_bytes(), deadline)?;
    let status = read_status(&mut stream, deadline);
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

    #[test]
    fn given_paths_with_special_bytes_when_encoded_then_they_are_percent_encoded_as_httplib_did() {
        // GIVEN paths with controls, httplib's listed characters and non-ASCII
        // WHEN they are turned into request targets
        // THEN those bytes are percent-encoded and the rest stay
        assert_eq!(
            encode_request_target("/hook\r\nX-Injected: 1"),
            "/hook%0D%0AX-Injected:%201"
        );
        assert_eq!(encode_request_target("/a b+c'd,e;f"), "/a%20b%2Bc%27d%2Ce%3Bf");
        assert_eq!(encode_request_target("/caf\u{e9}\u{7f}\t"), "/caf%C3%A9%7F%09");
        assert_eq!(
            encode_request_target("/services/T0/B0-x_y.z~:@!$&()*="),
            "/services/T0/B0-x_y.z~:@!$&()*="
        );
        assert_eq!(encode_request_target("/a\0b"), "/a");
    }

    #[test]
    fn given_targets_with_a_fragment_when_encoded_then_the_fragment_is_dropped() {
        // GIVEN targets with a fragment, before and after a query
        // WHEN they are turned into request targets
        // THEN everything from the '#' on is gone
        assert_eq!(encode_request_target("/hook#section"), "/hook");
        assert_eq!(encode_request_target("/hook?x=1#section?y=2"), "/hook?x=1");
        assert_eq!(encode_request_target("/#only"), "/");
    }

    #[test]
    fn given_queries_when_encoded_then_each_pair_is_decoded_and_encoded_again() {
        // GIVEN queries with spaces, escapes, bare keys and empty pairs
        // WHEN they are turned into request targets
        // THEN they come out as httplib's normalize_query_string made them
        assert_eq!(encode_request_target("/h?x=1&y=a b"), "/h?x=1&y=a+b");
        assert_eq!(encode_request_target("/h?a=%20&b=%2b&c=%4a"), "/h?a=+&b=%2B&c=J");
        assert_eq!(
            encode_request_target("/h?a=100%&b=%zz&c=%4"),
            "/h?a=100%25&b=%25zz&c=%254"
        );
        assert_eq!(encode_request_target("/h?flag&empty="), "/h?flag&empty=");
        assert_eq!(encode_request_target("/h?&& a=1 &\t&=x"), "/h?a=1");
        assert_eq!(encode_request_target("/h?=x"), "/h");
        assert_eq!(encode_request_target("/h?"), "/h");
        assert_eq!(encode_request_target("/h?k=v/w?z:@"), "/h?k=v/w?z:@");
        assert_eq!(encode_request_target("/h?k=%0D%0A"), "/h?k=%0D%0A");
    }

    #[test]
    fn given_a_resolver_slower_than_the_timeout_when_resolving_then_it_times_out_without_waiting_for_it() {
        // GIVEN a resolver that takes far longer than the timeout
        static SLOTS: LookupSlots = LookupSlots::new(1);
        let started = Instant::now();

        // WHEN a name is resolved within 50 ms
        let resolved = resolve_within(&SLOTS, Duration::from_millis(50), || {
            std::thread::sleep(Duration::from_secs(5));
            Ok(Vec::new())
        });

        // THEN it gives up at the timeout
        assert_eq!(resolved.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(2), "{:?}", started.elapsed());
    }

    /// A lookup that answers only once `release` is sent to (or dropped).
    fn held_lookup(release: mpsc::Receiver<()>) -> impl FnOnce() -> io::Result<Vec<SocketAddr>> + Send + 'static {
        move || {
            let _ = release.recv();
            Ok(Vec::new())
        }
    }

    #[test]
    fn given_lookups_the_resolver_never_answered_when_the_limit_is_reached_then_no_further_thread_is_started() {
        // GIVEN room for two lookups, and two that time out while the
        // resolver keeps their threads
        static SLOTS: LookupSlots = LookupSlots::new(2);
        let (release_first, first) = mpsc::channel();
        let (release_second, second) = mpsc::channel();
        for held in [first, second] {
            let resolved = resolve_within(&SLOTS, Duration::from_millis(20), held_lookup(held));
            assert_eq!(resolved.unwrap_err().kind(), io::ErrorKind::TimedOut);
        }

        // WHEN a third lookup is asked for
        let started = Instant::now();
        let ran = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let ran_inside = std::sync::Arc::clone(&ran);
        let refused = resolve_within(&SLOTS, Duration::from_secs(5), move || {
            ran_inside.store(true, std::sync::atomic::Ordering::SeqCst);
            Ok(Vec::new())
        });

        // THEN it fails at once without running: no thread is added to the two
        // still waiting for the resolver
        assert_eq!(refused.unwrap_err().kind(), io::ErrorKind::ResourceBusy);
        assert!(started.elapsed() < Duration::from_secs(1), "{:?}", started.elapsed());
        assert!(!ran.load(std::sync::atomic::Ordering::SeqCst));

        // AND once the resolver answers them, their slots come back
        drop((release_first, release_second));
        let deadline = Instant::now() + Duration::from_secs(5);
        while SLOTS.running() > 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        let resolved = resolve_within(&SLOTS, Duration::from_secs(5), || Ok(vec![socket("8.8.8.8:80")]));
        assert_eq!(resolved.expect("a slot is free"), vec![socket("8.8.8.8:80")]);
    }

    /// A receiver on loopback that reads the request, then sends `reply` one
    /// byte every `interval`, for at most 10 seconds.
    fn trickling_receiver(reply: &'static [u8], interval: Duration) -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a loopback port");
        let port = listener.local_addr().expect("its address").port();
        std::thread::spawn(move || {
            let Ok((mut stream, _)) = listener.accept() else { return };
            let mut request = [0u8; 4096];
            let _ = stream.read(&mut request);
            let stop = Instant::now() + Duration::from_secs(10);
            for byte in reply.iter().cycle() {
                if Instant::now() > stop || stream.write_all(&[*byte]).is_err() {
                    return;
                }
                std::thread::sleep(interval);
            }
        });
        port
    }

    #[test]
    fn given_a_receiver_that_trickles_its_status_line_when_posting_then_the_request_ends_at_the_timeout() {
        // GIVEN a receiver that sends a status line that never ends, one byte
        // every 100 ms: each read completes well within the timeout
        let port = trickling_receiver(b"HTTP/1.1 200 OK", Duration::from_millis(100));
        let target = WebhookTarget {
            host: "127.0.0.1".to_string(),
            port,
            path: "/hook".to_string(),
        };

        // WHEN a webhook is posted to it with a 500 ms timeout
        let (done, finished) = mpsc::channel();
        let started = Instant::now();
        std::thread::spawn(move || {
            let _ = done.send(post_json(&target, "{}", Duration::from_millis(500)));
        });

        // THEN the request gives up once the 500 ms are spent, with no status
        let status = finished
            .recv_timeout(Duration::from_secs(3))
            .expect("the request ended within 3 seconds");
        assert_eq!(status, None);
        assert!(started.elapsed() < Duration::from_secs(2), "{:?}", started.elapsed());
    }

    #[test]
    fn given_a_receiver_that_answers_within_the_timeout_when_posting_then_its_status_is_returned() {
        // GIVEN a receiver that sends its status line a byte every millisecond
        let port = trickling_receiver(b"HTTP/1.1 204 No Content\r\n\r\n", Duration::from_millis(1));
        let target = WebhookTarget {
            host: "127.0.0.1".to_string(),
            port,
            path: "/hook".to_string(),
        };

        // WHEN a webhook is posted to it with a 5 second timeout
        let status = post_json(&target, "{}", Duration::from_secs(5));

        // THEN the status is read
        assert_eq!(status, Some(204));
    }

    fn socket(text: &str) -> SocketAddr {
        text.parse().expect("a socket address")
    }

    #[test]
    fn given_a_name_resolving_to_restricted_and_public_addresses_when_filtered_then_only_the_public_ones_stay_in_order()
    {
        // GIVEN resolved addresses mixing loopback, private, link-local
        // (cloud metadata), IPv4-mapped private and NAT64 forms with public ones
        let resolved = vec![
            socket("127.0.0.1:80"),
            socket("8.8.8.8:80"),
            socket("[::1]:80"),
            socket("10.0.0.5:80"),
            socket("169.254.169.254:80"),
            socket("[2001:4860:4860::8888]:80"),
            socket("[::ffff:192.168.1.1]:80"),
            socket("[64:ff9b::a00:1]:80"),
            socket("1.1.1.1:80"),
        ];

        // WHEN the restricted ones are dropped
        let permitted = permitted_addresses("hooks.example.net", resolved);

        // THEN the public addresses stay, in the resolver's order
        assert_eq!(
            permitted.expect("public addresses remain"),
            vec![
                socket("8.8.8.8:80"),
                socket("[2001:4860:4860::8888]:80"),
                socket("1.1.1.1:80")
            ]
        );
    }

    #[test]
    fn given_a_name_resolving_only_to_restricted_addresses_when_filtered_then_it_is_refused() {
        // GIVEN a name whose every address is restricted
        let resolved = vec![socket("127.0.0.1:80"), socket("[fd00::1]:80"), socket("172.16.0.1:80")];

        // WHEN the restricted ones are dropped
        let permitted = permitted_addresses("internal.example.net", resolved);

        // THEN no connection may be tried
        let error = permitted.expect_err("nothing is left to reach");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(error.to_string().contains("internal.example.net"), "{error}");
    }

    #[test]
    fn given_a_name_the_resolver_answered_with_no_address_when_filtered_then_nothing_is_refused() {
        // GIVEN an empty answer
        // WHEN filtered
        // THEN it stays empty, for the connection to fail as "no address"
        assert_eq!(
            permitted_addresses("empty.example.net", Vec::new()).expect("empty"),
            Vec::new()
        );
    }

    #[test]
    fn given_a_deadline_already_past_when_connecting_then_no_address_is_tried() {
        // GIVEN a listening address and a deadline that has passed
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().expect("address");

        // WHEN a connection is made before that deadline
        let connected = connect_before(&[address], Instant::now());

        // THEN it times out instead of spending more time
        assert_eq!(connected.unwrap_err().kind(), io::ErrorKind::TimedOut);
    }
}
