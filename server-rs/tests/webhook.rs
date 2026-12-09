//! Webhook URL parsing accepts only public HTTP webhook targets (port of
//! `server_tests/webhook_security_test.cpp`).

use thewatcher_server::webhook::{WebhookTarget, is_restricted_ip, parse_webhook_url};

#[test]
fn given_a_public_http_url_with_the_default_port_when_parsed_then_host_port_and_path_are_read() {
    // GIVEN a public HTTP webhook URL
    // WHEN the URL uses the default port
    let target = parse_webhook_url("http://hooks.example.com/alert");

    // THEN the target host, port, and path are parsed
    assert_eq!(
        target,
        Some(WebhookTarget {
            host: "hooks.example.com".to_string(),
            port: 80,
            path: "/alert".to_string(),
        })
    );
}

#[test]
fn given_a_public_http_url_with_a_port_and_query_when_parsed_then_both_are_preserved() {
    // GIVEN a public HTTP webhook URL
    // WHEN the URL includes an explicit port and query string
    let target = parse_webhook_url("http://hooks.example.com:8080/a?severity=red");

    // THEN the explicit port and full request path are preserved
    assert_eq!(
        target,
        Some(WebhookTarget {
            host: "hooks.example.com".to_string(),
            port: 8080,
            path: "/a?severity=red".to_string(),
        })
    );
}

#[test]
fn given_a_url_with_no_path_when_parsed_then_the_path_is_a_slash() {
    // GIVEN URLs whose authority ends the URL, or is followed by a query or fragment
    // WHEN parsed
    // THEN the request path starts with '/'
    assert_eq!(
        parse_webhook_url("http://hooks.example.com").map(|t| t.path),
        Some("/".to_string())
    );
    assert_eq!(
        parse_webhook_url("http://hooks.example.com?x=1").map(|t| t.path),
        Some("/?x=1".to_string())
    );
    assert_eq!(
        parse_webhook_url("http://hooks.example.com#frag").map(|t| t.path),
        Some("/#frag".to_string())
    );
}

#[test]
fn given_an_upper_case_host_when_parsed_then_it_is_lower_cased() {
    // GIVEN a host in mixed case
    // WHEN parsed
    // THEN the host is lower case
    assert_eq!(
        parse_webhook_url("http://Hooks.EXAMPLE.com/x").map(|t| t.host),
        Some("hooks.example.com".to_string())
    );
}

#[test]
fn given_special_purpose_ranges_when_a_webhook_targets_or_resolves_to_them_then_each_is_restricted() {
    // GIVEN addresses in 192.0.0.0/24 (IETF protocol assignments, DS-Lite),
    // 2001::/32 (Teredo) and 3fff::/20 (documentation, RFC 9637)
    let restricted = [
        "192.0.0.1",
        "192.0.0.170",
        "192.0.0.255",
        "2001::1",
        "2001:0:ffff:ffff:ffff:ffff:ffff:ffff",
        "3fff::1",
        "3fff:fff:ffff::1",
    ];

    for address in restricted {
        // WHEN a webhook URL names it, or a host name resolves to it
        let url = if address.contains(':') {
            format!("http://[{address}]/alert")
        } else {
            format!("http://{address}/alert")
        };

        // THEN the URL is refused and the resolved address is not connected to
        assert!(parse_webhook_url(&url).is_none(), "{url}");
        let ip: std::net::IpAddr = address.parse().unwrap();
        assert!(is_restricted_ip(ip), "{address}");
    }
}

#[test]
fn given_addresses_next_to_the_special_purpose_ranges_when_checked_then_they_are_not_restricted() {
    // GIVEN public addresses just outside 192.0.0.0/24, 2001::/32 and 3fff::/20
    let public = [
        "192.0.1.1",
        "191.255.255.255",
        "2001:1::1",
        "2001:4860::1",
        "3fff:1000::1",
        "3ffe::1",
    ];

    // WHEN each is checked
    // THEN none is restricted
    for address in public {
        let ip: std::net::IpAddr = address.parse().unwrap();
        assert!(!is_restricted_ip(ip), "{address}");
    }
}

#[test]
fn given_restricted_or_malformed_webhook_urls_when_each_is_parsed_then_the_parser_rejects_it() {
    // GIVEN webhook URLs that point at restricted or malformed targets
    let rejected = [
        "https://hooks.example.com/alert",
        "http://localhost/alert",
        "http://127.0.0.1/alert",
        "http://10.0.0.5/alert",
        "http://100.64.0.1/alert",
        "http://169.254.169.254/latest/meta-data",
        "http://172.20.10.2/alert",
        "http://192.168.1.2/alert",
        "http://198.18.0.1/alert",
        "http://224.0.0.1/alert",
        "http://[::1]/alert",
        "http://[0:0:0:0:0:0:0:1]/alert",
        "http://[::]/alert",
        "http://[0:0:0:0:0:0:0:0]/alert",
        "http://[::ffff:127.0.0.1]/alert",
        "http://[fd00::1]/alert",
        "http://[fe80::1]/alert",
        "http://[2001:db8::1]/alert",
        "http://[2001:2::1]/alert",
        "http://user@hooks.example.com/alert",
        "http://hooks.example.com:0/alert",
        "http://hooks.example.com:70000/alert",
        "http://hooks.example.com:notaport/alert",
    ];

    // WHEN each URL is parsed
    // THEN the parser rejects it
    for url in rejected {
        assert!(parse_webhook_url(url).is_none(), "{url}");
    }
}

#[test]
fn given_hosts_the_resolver_reads_as_restricted_addresses_when_parsed_then_each_is_rejected() {
    // GIVEN hosts that getaddrinfo() resolves to restricted addresses (issue #142)
    // Each entry resolves (glibc) to loopback, private, link-local or "this
    // host" addresses although it is not a canonical dotted quad.
    let rejected = [
        "http://0251.0376.0251.0376/",  // octal 169.254.169.254
        "http://012.0.0.1/",            // octal 10.0.0.1
        "http://0177.0.0.1/",           // octal 127.0.0.1
        "http://0x7f.0.0.1/",           // hex part
        "http://0x7f000001/",           // single hex number
        "http://0X7F000001/",           // upper-case hex prefix
        "http://2130706433/",           // single decimal number
        "http://127.1/",                // two-part form
        "http://10.1/",                 // two-part form
        "http://0/",                    // 0.0.0.0
        "http://0:9000/",               // 0.0.0.0 with port
        "http://127.0.0.1./",           // trailing dot
        "http://8.8.8.8./",             // trailing dot (not canonical either)
        "http://[::127.0.0.1]/",        // IPv4-compatible
        "http://[::8.8.8.8]/",          // IPv4-compatible, deprecated
        "http://[::ffff:0:7f00:1]/",    // IPv4-translated
        "http://[64:ff9b::7f00:1]/",    // NAT64 to 127.0.0.1
        "http://[64:ff9b::a9fe:a9fe]/", // NAT64 to 169.254.169.254
        "http://[64:ff9b:1::1]/",       // NAT64 local-use prefix
        "http://[2002:7f00:1::]/",      // 6to4 for 127.0.0.1
        "http://[2002:a00:1::1]/",      // 6to4 for 10.0.0.1
        "http://[fec0::1]/",            // site-local
        "http://[100::1]/",             // discard-only
    ];

    // WHEN each URL is parsed
    // THEN the parser rejects each one
    for url in rejected {
        assert!(parse_webhook_url(url).is_none(), "{url}");
    }
}

#[test]
fn given_public_targets_that_only_look_similar_when_parsed_then_each_is_accepted() {
    // GIVEN public look-alike targets
    let accepted = [
        "http://8.8.8.8/",
        "http://1.0.0.1/",
        "http://100.63.0.1/",
        "http://123.example.com/",
        "http://0x.example.com/",
        "http://hooks.example.com./",
        "http://[2001:4860:4860::8888]/",
        "http://[64:ff9b::808:808]/", // NAT64 to 8.8.8.8
        "http://[2002:808:808::1]/",  // 6to4 for 8.8.8.8
    ];

    // WHEN each URL is parsed
    // THEN the parser accepts each one
    for url in accepted {
        assert!(parse_webhook_url(url).is_some(), "{url}");
    }
}

#[test]
fn given_an_overlong_or_empty_url_when_parsed_then_it_is_rejected() {
    // GIVEN an empty URL and one over 2048 bytes
    let long = format!("http://hooks.example.com/{}", "a".repeat(2048));

    // WHEN parsed
    // THEN both are rejected
    assert!(parse_webhook_url("").is_none());
    assert!(parse_webhook_url(&long).is_none());
}

#[test]
fn given_an_ipv6_literal_with_a_port_when_parsed_then_the_host_has_no_brackets() {
    // GIVEN a bracketed public IPv6 literal with a port
    // WHEN parsed
    let target = parse_webhook_url("http://[2001:4860:4860::8888]:8443/hook").expect("a public target");

    // THEN the host is the bare address, so the client can bracket it itself
    assert_eq!(target.host, "2001:4860:4860::8888");
    assert_eq!(target.port, 8443);
}
