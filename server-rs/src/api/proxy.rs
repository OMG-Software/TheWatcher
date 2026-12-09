//! Trusted reverse proxies and the client address used for login throttling
//! (`ProxyRange`, `parse_proxy_range` and `ApiServer::client_ip` of
//! `server/api.cpp`).

use std::net::{Ipv4Addr, Ipv6Addr};

use super::request::Request;

/// Bucket for requests whose forwarded client address is malformed.
pub const UNKNOWN_CLIENT: &str = "unknown-client";

/// A trusted-proxy network: address bytes (IPv4 as IPv4-mapped IPv6), family and
/// the number of leading bits that must match.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProxyRange {
    pub bytes: [u8; 16],
    pub prefix_bits: u32,
    /// Address family; a range only matches its own family.
    pub is_v4: bool,
}

/// A parsed address: 16 bytes (IPv4 stored IPv4-mapped) plus its family. An
/// IPv4-mapped IPv6 literal such as ::ffff:192.0.2.1 counts as IPv4, so a
/// trusted range of one family never matches the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpAddr {
    pub bytes: [u8; 16],
    pub is_v4: bool,
}

/// Strips leading and trailing spaces and tabs.
fn trim_ws(text: &str) -> &str {
    text.trim_matches([' ', '\t'])
}

fn is_mapped_v4(bytes: &[u8; 16]) -> bool {
    bytes[..10].iter().all(|b| *b == 0) && bytes[10] == 0xff && bytes[11] == 0xff
}

/// Strictly parses an IPv4 or IPv6 literal (no zone, no port).
pub fn parse_ip(text: &str) -> Option<IpAddr> {
    if text.is_empty() || text.len() > 45 {
        return None;
    }
    if let Ok(v6) = text.parse::<Ipv6Addr>() {
        let bytes = v6.octets();
        return Some(IpAddr {
            bytes,
            is_v4: is_mapped_v4(&bytes),
        });
    }
    let v4 = text.parse::<Ipv4Addr>().ok()?;
    let mut bytes = [0u8; 16];
    bytes[10] = 0xff;
    bytes[11] = 0xff;
    bytes[12..].copy_from_slice(&v4.octets());
    Some(IpAddr { bytes, is_v4: true })
}

/// Canonical text form, so "::1" and "0:0::1" share one throttle bucket.
pub fn format_ip(ip: &IpAddr) -> String {
    if ip.is_v4 {
        Ipv4Addr::new(ip.bytes[12], ip.bytes[13], ip.bytes[14], ip.bytes[15]).to_string()
    } else {
        Ipv6Addr::from(ip.bytes).to_string()
    }
}

/// Parses "addr" or "addr/prefix". The prefix of a dotted IPv4 range counts
/// IPv4 bits; an IPv6 literal counts all 128 bits (an IPv4-mapped literal needs
/// a prefix of at least 96). Returns `None` for anything malformed.
pub fn parse_proxy_range(entry: &str) -> Option<ProxyRange> {
    let entry = trim_ws(entry);
    let (addr, prefix) = match entry.split_once('/') {
        Some((addr, prefix)) => (addr, Some(prefix)),
        None => (entry, None),
    };
    let ip = parse_ip(addr)?;
    let dotted_v4 = !addr.contains(':');
    let mut bits: u32 = if dotted_v4 { 32 } else { 128 };
    if let Some(digits) = prefix {
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let parsed: u32 = digits.parse().ok()?;
        if parsed > bits {
            return None;
        }
        bits = parsed;
    }
    let prefix_bits = if dotted_v4 { bits + 96 } else { bits };
    if ip.is_v4 && prefix_bits < 96 {
        return None;
    }
    Some(ProxyRange {
        bytes: ip.bytes,
        prefix_bits,
        is_v4: ip.is_v4,
    })
}

fn in_range(ip: &IpAddr, range: &ProxyRange) -> bool {
    if ip.is_v4 != range.is_v4 {
        return false;
    }
    let full = (range.prefix_bits / 8) as usize;
    if ip.bytes[..full] != range.bytes[..full] {
        return false;
    }
    let remainder = range.prefix_bits % 8;
    if remainder == 0 {
        return true;
    }
    let mask = 0xFFu8 << (8 - remainder);
    (ip.bytes[full] & mask) == (range.bytes[full] & mask)
}

fn is_trusted(proxies: &[ProxyRange], ip: &IpAddr) -> bool {
    proxies.iter().any(|range| in_range(ip, range))
}

/// Returns the address used for login throttling. The TCP peer is used unless
/// it is a trusted proxy. For a trusted proxy the single X-Real-IP value wins
/// (the proxy must set or overwrite it); otherwise every X-Forwarded-For line
/// is joined and walked right to left, skipping trusted proxies, and the first
/// untrusted entry is the client. A header that is present but not a valid IP
/// yields [`UNKNOWN_CLIENT`], a bucket of its own: falling back to the peer
/// would let one malformed request throttle every user behind the proxy.
pub fn client_ip(request: &Request, proxies: &[ProxyRange]) -> String {
    let remote = request.remote_addr.as_str();
    let peer = parse_ip(remote);
    if !peer.is_some_and(|peer| is_trusted(proxies, &peer)) {
        return remote.to_string();
    }

    let real_ip_lines = request.header_count("X-Real-IP");
    if real_ip_lines > 0 {
        let ip = if real_ip_lines == 1 {
            parse_ip(trim_ws(request.header("X-Real-IP")))
        } else {
            None
        };
        return ip.map_or_else(|| UNKNOWN_CLIENT.to_string(), |ip| format_ip(&ip));
    }

    let xff_lines = request.header_count("X-Forwarded-For");
    let xff = (0..xff_lines)
        .map(|line| request.header_at("X-Forwarded-For", line))
        .collect::<Vec<_>>()
        .join(",");

    // A header that was sent must be a list of valid addresses: one empty or
    // invalid entry anywhere (",", "a,", ",a", "junk, a") makes it malformed,
    // however many valid hops sit beside it. Absent means no header line.
    if xff_lines > 0 && xff.split(',').any(|entry| parse_ip(trim_ws(entry)).is_none()) {
        return UNKNOWN_CLIENT.to_string();
    }

    let mut rest = xff.as_str();
    while !rest.is_empty() {
        let (head, entry) = match rest.rfind(',') {
            Some(comma) => (&rest[..comma], &rest[comma + 1..]),
            None => ("", rest),
        };
        rest = head;
        let Some(ip) = parse_ip(trim_ws(entry)) else {
            return UNKNOWN_CLIENT.to_string();
        };
        if !is_trusted(proxies, &ip) {
            return format_ip(&ip);
        }
    }
    // No forwarding header, or only trusted hops: the proxy itself.
    remote.to_string()
}
