//! The address an agent connected from (port of `server/peer_address.hpp`).

use std::net::{Ipv4Addr, Ipv6Addr};

/// Reduces a ZeroMQ "Peer-Address" message property to a bare IP literal.
/// libzmq 4.3.5 reports the IP alone ("192.0.2.7", "2001:db8::7"); "ip:port"
/// and "[ipv6]:port" are accepted too, without the port. Returns an empty string for anything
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
            None
        } else if let Some(port) = after.strip_prefix(':') {
            Some(port)
        } else {
            return String::new();
        };
        (&rest[..close], port)
    } else {
        match peer.find(':') {
            // Exactly one colon: IPv4 with a port. More colons is a bare IPv6 literal.
            Some(colon) if !peer[colon + 1..].contains(':') => (&peer[..colon], Some(&peer[colon + 1..])),
            _ => (peer, None),
        }
    };

    // The port is not kept, but a malformed one (empty after its ':', too long,
    // not digits) means the value is not what ZeroMQ produces, so reject it
    // rather than guess.
    if let Some(port) = port
        && (port.is_empty() || port.len() > 5 || !port.bytes().all(|b| b.is_ascii_digit()))
    {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn given_an_ipv4_address_in_the_forms_libzmq_reports_when_parsed_then_the_port_is_dropped() {
        // GIVEN IPv4 peer addresses, with and without a port
        // WHEN parsed
        // THEN an IPv4 address loses its port
        assert_eq!(parse_peer_ip("192.168.1.5:54321"), "192.168.1.5");
        assert_eq!(parse_peer_ip("127.0.0.1"), "127.0.0.1");
    }

    #[test]
    fn given_a_bracketed_ipv6_address_when_parsed_then_brackets_and_port_are_dropped() {
        // GIVEN bracketed IPv6 peer addresses
        // WHEN parsed
        // THEN they lose their brackets and port
        assert_eq!(parse_peer_ip("[2001:db8::1]:5555"), "2001:db8::1");
        assert_eq!(parse_peer_ip("[::1]:9"), "::1");
        assert_eq!(parse_peer_ip("[::1]"), "::1");
    }

    #[test]
    fn given_a_bare_ipv6_address_when_parsed_then_it_is_accepted() {
        // GIVEN bare IPv6 addresses
        // WHEN parsed
        // THEN they are accepted
        assert_eq!(parse_peer_ip("::1"), "::1");
        assert_eq!(parse_peer_ip("::ffff:10.0.0.7"), "::ffff:10.0.0.7");
    }

    #[test]
    fn given_an_ipv6_zone_identifier_when_parsed_then_it_is_dropped() {
        // GIVEN an address with a zone
        // WHEN parsed
        // THEN the zone is dropped
        assert_eq!(parse_peer_ip("[fe80::1%eth0]:4000"), "fe80::1");
    }

    #[test]
    fn given_values_that_are_not_addresses_when_parsed_then_every_one_is_rejected_as_an_empty_string() {
        // GIVEN values that are not addresses
        let too_long = "1".repeat(200);
        let cases = [
            "",
            "unknown",
            "<script>alert(1)</script>:80",
            "999.1.1.1:80",
            "1.2.3.4:80x",
            "1.2.3.4:123456",
            "1.2.3.4\n:80",
            "1.2.3.4:5:6",
            "[1.2.3.4",
            "[::1]x",
            "evil.example.com:80",
            too_long.as_str(),
            "1.2.3.4\0:80",
        ];

        // WHEN parsed
        // THEN every one is rejected as an empty string
        for peer in cases {
            assert_eq!(parse_peer_ip(peer), "", "{peer:?}");
        }
    }

    #[test]
    fn given_a_peer_of_exactly_the_length_limit_when_parsed_then_the_limit_is_64_bytes() {
        // GIVEN a 64 byte zoned IPv6 literal and one byte more
        let at_limit = format!("fe80::1%{}", "z".repeat(64 - "fe80::1%".len()));
        let over = format!("{at_limit}z");

        // WHEN parsed
        // THEN the first is read and the second rejected for its length
        assert_eq!(at_limit.len(), 64);
        assert_eq!(parse_peer_ip(&at_limit), "fe80::1");
        assert_eq!(parse_peer_ip(&over), "");
    }

    #[test]
    fn given_a_peer_address_with_a_colon_but_no_port_when_parsed_then_it_is_rejected() {
        // GIVEN IPv4 and bracketed IPv6 addresses followed by a colon and nothing else
        // WHEN parsed
        // THEN neither is taken as an address: ZeroMQ never reports an empty port
        assert_eq!(parse_peer_ip("1.2.3.4:"), "");
        assert_eq!(parse_peer_ip("[::1]:"), "");
    }
}
