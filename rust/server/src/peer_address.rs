//! The address an agent connected from (port of `server/peer_address.hpp`).

use std::net::{Ipv4Addr, Ipv6Addr};

/// Reduces a ZeroMQ "Peer-Address" message property ("ip:port" or
/// "[ipv6]:port") to a bare IP literal. Returns an empty string for anything
/// that is not a valid IPv4 or IPv6 address, so the result is safe to store,
/// log and put in JSON without further escaping. An IPv6 zone ("%eth0") is
/// dropped. The value is the address the server saw: behind a NAT or proxy it
/// is that device's address, not the agent's own.
pub fn parse_peer_ip(peer: &str) -> String {
    const MAX_PEER_LENGTH: usize = 64;
    if peer.is_empty() || peer.len() > MAX_PEER_LENGTH {
        return String::new();
    }

    let (host, port) = if let Some(rest) = peer.strip_prefix('[') {
        let Some(close) = rest.find(']') else {
            return String::new();
        };
        let after = &rest[close + 1..];
        let port = if after.is_empty() {
            ""
        } else if let Some(port) = after.strip_prefix(':') {
            port
        } else {
            return String::new();
        };
        (&rest[..close], port)
    } else {
        match peer.find(':') {
            // Exactly one colon: IPv4 with a port. More colons is a bare IPv6 literal.
            Some(colon) if !peer[colon + 1..].contains(':') => (&peer[..colon], &peer[colon + 1..]),
            _ => (peer, ""),
        }
    };

    // The port is not kept, but a malformed one means the value is not what
    // ZeroMQ produces, so reject it rather than guess.
    if port.len() > 5 || !port.bytes().all(|b| b.is_ascii_digit()) {
        return String::new();
    }

    let address = host.split('%').next().unwrap_or_default();
    if address.is_empty() || address.contains('\0') {
        return String::new();
    }
    if address.parse::<Ipv4Addr>().is_ok() || address.parse::<Ipv6Addr>().is_ok() {
        return address.to_string();
    }
    String::new()
}
