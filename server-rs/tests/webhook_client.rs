//! The outbound HTTP/1.1 client that delivers webhooks (the `httplib::Client`
//! call of `server/notification_worker.cpp`), against a local listener.

mod support;

use std::time::{Duration, Instant};

use support::captured_log::CapturedLog;
use support::http_listener::HttpListener;
use thewatcher_server::notification_worker::{Notification, deliver_notification};
use thewatcher_server::webhook::{WebhookTarget, host_header_value, parse_status_line};

fn notification_for(port: u16, body: &str) -> Notification {
    Notification {
        url: format!("http://127.0.0.1:{port}/hook"),
        target: WebhookTarget {
            host: "127.0.0.1".to_string(),
            port,
            path: "/hook?x=1".to_string(),
        },
        body: body.to_string(),
        timeout_seconds: 2,
        ..Notification::default()
    }
}

#[test]
fn given_a_listener_answering_204_when_a_notification_is_delivered_then_the_status_is_returned() {
    // GIVEN a listener answering 204
    let listener = HttpListener::start(1, Some("HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n"));

    // WHEN a notification is delivered
    let status = deliver_notification(&notification_for(listener.port(), "{\"a\":1}"));

    // THEN the HTTP status is returned
    assert_eq!(status, 204);
}

#[test]
fn given_a_listener_when_a_notification_is_delivered_then_a_json_post_with_a_host_header_arrives() {
    // GIVEN a listener
    let listener = HttpListener::start(1, Some("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"));
    let port = listener.port();

    // WHEN a notification is delivered
    deliver_notification(&notification_for(port, "{\"a\":1}"));

    // THEN the request is a POST of the path and query, with the Host header
    // (port included, it is not 80), the JSON content type and the exact body
    let requests = listener.finish();
    assert_eq!(requests.len(), 1);
    let request = &requests[0];
    assert!(request.starts_with("POST /hook?x=1 HTTP/1.1\r\n"), "{request}");
    assert!(
        request.contains(&format!("\r\nHost: 127.0.0.1:{port}\r\n")),
        "{request}"
    );
    assert!(request.contains("\r\nContent-Type: application/json\r\n"), "{request}");
    assert!(request.contains("\r\nContent-Length: 7\r\n"), "{request}");
    assert!(request.ends_with("\r\n\r\n{\"a\":1}"), "{request}");
}

#[test]
fn given_a_redirect_when_a_notification_is_delivered_then_it_is_not_followed() {
    // GIVEN a listener answering 302 to another location
    let listener = HttpListener::start(
        1,
        Some("HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/elsewhere\r\nContent-Length: 0\r\n\r\n"),
    );

    // WHEN a notification is delivered
    let status = deliver_notification(&notification_for(listener.port(), "{}"));

    // THEN the 3xx status is returned and only one request was made
    assert_eq!(status, 302);
    assert_eq!(listener.finish().len(), 1);
}

#[test]
fn given_a_response_that_is_not_http_when_delivered_then_the_status_is_zero() {
    // GIVEN listeners answering with garbage, a bad version, a short code and a non-numeric code
    for response in [
        "garbage\r\n\r\n",
        "HTTP/2 200 OK\r\n\r\n",
        "HTTP/1.1 20 OK\r\n\r\n",
        "HTTP/1.1 2x0 OK\r\n\r\n",
        "HTTP/1.1 2000 OK\r\n\r\n",
    ] {
        let listener = HttpListener::start(1, Some(response));

        // WHEN a notification is delivered
        let status = deliver_notification(&notification_for(listener.port(), "{}"));

        // THEN no status is reported
        assert_eq!(status, 0, "{response:?}");
    }
}

#[test]
fn given_nothing_listening_when_a_notification_is_delivered_then_the_status_is_zero() {
    // GIVEN a port nothing listens on (a listener that was closed)
    let port = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        listener.local_addr().expect("address").port()
    };

    // WHEN a notification is delivered
    let status = deliver_notification(&notification_for(port, "{}"));

    // THEN the connection failure is reported as status 0
    assert_eq!(status, 0);
}

#[test]
fn given_a_host_name_that_resolves_only_to_loopback_when_a_notification_is_delivered_then_no_connection_is_made() {
    // GIVEN a listener on 127.0.0.1 and a webhook target naming it "localhost",
    // a name every resolver answers with loopback addresses only (ADR-0015)
    let log = CapturedLog::new();
    let listener = HttpListener::start(1, Some("HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n"));
    let mut notification = notification_for(listener.port(), "{}");
    notification.target.host = "localhost".to_string();
    // Room for a refused [::1] first: Windows takes about 2 s to give up on it.
    notification.timeout_seconds = 5;

    // WHEN a notification is delivered
    let status = deliver_notification(&notification);

    // THEN nothing is sent: no status, no request reached the listener, and a
    // warning names the host
    assert_eq!(status, 0, "the notification reached the restricted address");
    assert!(listener.requests().is_empty());
    log.settle();
    assert!(
        log.read().contains("localhost resolves only to restricted addresses"),
        "{}",
        log.read()
    );
}

#[test]
fn given_a_listener_that_never_answers_when_delivered_then_it_gives_up_after_the_timeout() {
    // GIVEN a listener that reads the request and never answers
    let listener = HttpListener::start(1, None);
    let mut notification = notification_for(listener.port(), "{}");
    notification.timeout_seconds = 1;

    // WHEN a notification is delivered
    let started = Instant::now();
    let status = deliver_notification(&notification);

    // THEN no status is reported, within a bounded time
    assert_eq!(status, 0);
    assert!(started.elapsed() < Duration::from_secs(10));
}

#[test]
fn given_hosts_and_ports_when_the_host_header_is_built_then_ipv6_is_bracketed_and_port_80_is_left_out() {
    // GIVEN a name, an IPv4 literal and an IPv6 literal with default and other ports
    // WHEN the Host header value is built
    // THEN IPv6 is bracketed and port 80 is implied
    assert_eq!(host_header_value("hooks.example.com", 80), "hooks.example.com");
    assert_eq!(host_header_value("hooks.example.com", 8080), "hooks.example.com:8080");
    assert_eq!(host_header_value("2001:4860:4860::8888", 80), "[2001:4860:4860::8888]");
    assert_eq!(
        host_header_value("2001:4860:4860::8888", 8443),
        "[2001:4860:4860::8888]:8443"
    );
}

#[test]
fn given_status_lines_when_parsed_then_only_well_formed_http_1_lines_give_a_status() {
    // GIVEN well-formed and malformed status lines
    // WHEN parsed
    // THEN only HTTP/1.0 and HTTP/1.1 with a three-digit code count
    assert_eq!(parse_status_line("HTTP/1.1 200 OK\r\n"), Some(200));
    assert_eq!(parse_status_line("HTTP/1.0 404\r\n"), Some(404));
    assert_eq!(parse_status_line("HTTP/1.1 503 \r\n"), Some(503));
    assert_eq!(parse_status_line("HTTP/1.2 200 OK\r\n"), None);
    assert_eq!(parse_status_line("HTTP/1.1  200 OK\r\n"), None);
    assert_eq!(parse_status_line("HTTP/1.1 200OK\r\n"), None);
    assert_eq!(parse_status_line("HTTP/1.1 \r\n"), None);
    assert_eq!(parse_status_line("200 OK\r\n"), None);
}

// -- The request target (PR #203 review) -----------------------------------------
// cpp-httplib, which delivered the C++ server's webhooks, percent-encoded the
// path and dropped the fragment before writing the request line.

fn notification_with_path(port: u16, path: &str) -> Notification {
    let mut notification = notification_for(port, "{}");
    notification.target.path = path.to_string();
    notification
}

#[test]
fn given_a_path_with_a_line_break_when_delivered_then_it_is_percent_encoded_and_no_header_is_injected() {
    // GIVEN a listener, and a webhook path that carries CR LF and a header
    let listener = HttpListener::start(1, Some("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"));
    let port = listener.port();

    // WHEN a notification is delivered
    deliver_notification(&notification_with_path(port, "/hook\r\nX-Injected: 1"));

    // THEN the line break stays inside the encoded request target
    let requests = listener.finish();
    assert_eq!(requests.len(), 1);
    let request = &requests[0];
    assert!(
        request.starts_with("POST /hook%0D%0AX-Injected:%201 HTTP/1.1\r\n"),
        "{request}"
    );
    assert!(!request.contains("\r\nX-Injected"), "{request}");
}

#[test]
fn given_a_url_with_a_fragment_when_delivered_then_the_fragment_is_not_sent() {
    // GIVEN a listener, and a webhook path with a query and a fragment
    let listener = HttpListener::start(1, Some("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"));
    let port = listener.port();

    // WHEN a notification is delivered
    deliver_notification(&notification_with_path(port, "/hook?x=1#section"));

    // THEN the request line has the path and query only
    let requests = listener.finish();
    assert_eq!(requests.len(), 1);
    assert!(
        requests[0].starts_with("POST /hook?x=1 HTTP/1.1\r\n"),
        "{}",
        requests[0]
    );
}
