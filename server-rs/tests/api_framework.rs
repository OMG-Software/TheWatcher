//! What clients observe from the HTTP layer, reproducing cpp-httplib's
//! behaviour: unknown paths and wrong methods, HEAD and OPTIONS, the default
//! security headers, CORS headers, keep-alive limits and request limits.

mod support;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use serde_json::json;

use support::api::{ADMIN_PASSWORD, ApiFixture, INITIAL_ADMIN_PASSWORD, login_as_default_admin};

#[test]
fn given_a_server_when_an_unknown_path_is_requested_then_it_is_404_with_no_body() {
    // GIVEN a running server
    let fx = ApiFixture::new();

    // WHEN an unknown path is requested
    let reply = fx.client.get("/api/nothing-here", &[]).unwrap();

    // THEN it is 404 with an empty body
    assert_eq!(reply.status, 404);
    assert!(reply.body.is_empty());
}

#[test]
fn given_a_known_path_when_it_is_requested_with_a_method_it_has_no_route_for_then_it_is_404() {
    // GIVEN a running server
    let fx = ApiFixture::new();

    // WHEN a path with only a POST route is requested with GET and DELETE
    let get = fx.client.get("/api/login", &[]).unwrap();
    let delete = fx.client.delete("/api/login", &[]).unwrap();

    // THEN both are 404 (cpp-httplib sends no 405)
    assert_eq!(get.status, 404);
    assert_eq!(delete.status, 404);
}

#[test]
fn given_a_path_with_a_trailing_slash_when_requested_then_it_does_not_match_the_route() {
    // GIVEN a running server
    let fx = ApiFixture::new();

    // WHEN /api/session/ is requested
    let reply = fx.client.get("/api/session/", &[]).unwrap();

    // THEN it is 404
    assert_eq!(reply.status, 404);
}

#[test]
fn given_an_options_request_when_sent_to_any_path_then_it_is_204_without_a_body() {
    // GIVEN a running server
    let fx = ApiFixture::new();

    // WHEN OPTIONS is sent to a route and to an unknown path
    let known = fx.client.send("OPTIONS", "/api/login", &[], None).unwrap();
    let unknown = fx.client.send("OPTIONS", "/anything/at/all", &[], None).unwrap();

    // THEN both answer 204 with no body and no CORS headers (no Origin was sent)
    assert_eq!(known.status, 204);
    assert_eq!(unknown.status, 204);
    assert!(known.body.is_empty());
    assert!(!known.has_header("Access-Control-Allow-Origin"));
}

#[test]
fn given_a_preflight_from_a_loopback_dashboard_when_sent_then_the_cors_headers_are_echoed() {
    // GIVEN a running server on 127.0.0.1
    let fx = ApiFixture::new();

    // WHEN a preflight carries a loopback Origin
    let reply = fx
        .client
        .send("OPTIONS", "/api/groups", &[("Origin", "http://127.0.0.1:5173")], None)
        .unwrap();

    // THEN the origin is allowed with credentials, the API's methods, the
    // tenant header a global user's dashboard sends (ADR-0018) and the session
    // user header of an action's steps
    assert_eq!(reply.status, 204);
    assert_eq!(reply.header("Access-Control-Allow-Origin"), "http://127.0.0.1:5173");
    assert_eq!(reply.header("Access-Control-Allow-Credentials"), "true");
    assert_eq!(
        reply.header("Access-Control-Allow-Headers"),
        "Content-Type, X-TheWatcher-Tenant, X-TheWatcher-Session-User"
    );
    assert_eq!(
        reply.header("Access-Control-Allow-Methods"),
        "GET,POST,PUT,DELETE,OPTIONS"
    );
    assert_eq!(reply.header("Vary"), "Origin");
}

#[test]
fn given_a_preflight_from_a_foreign_origin_when_sent_then_no_cors_headers_are_added() {
    // GIVEN a running server
    let fx = ApiFixture::new();

    // WHEN a preflight carries a foreign Origin
    let reply = fx
        .client
        .send("OPTIONS", "/api/groups", &[("Origin", "https://evil.example")], None)
        .unwrap();

    // THEN it is 204 without CORS headers
    assert_eq!(reply.status, 204);
    assert!(!reply.has_header("Access-Control-Allow-Origin"));
}

#[test]
fn given_a_head_request_when_sent_to_a_get_route_then_the_status_and_length_are_those_of_get_without_a_body() {
    // GIVEN a running server and a signed-in admin
    let mut fx = ApiFixture::new();
    assert!(login_as_default_admin(&mut fx.client));
    let get = fx.client.get("/api/session", &[]).unwrap();

    // WHEN HEAD is sent to the same route
    let head = fx.client.send("HEAD", "/api/session", &[], None).unwrap();

    // THEN it has GET's status and Content-Length, and no body
    assert_eq!(head.status, 200);
    assert_eq!(head.header("Content-Length"), get.body.len().to_string());
    assert!(head.body.is_empty());
}

#[test]
fn given_any_response_when_it_is_sent_then_it_carries_the_default_security_headers() {
    // GIVEN a running server
    let fx = ApiFixture::new();

    // WHEN a 404, a 401 and a 204 are requested
    let replies = [
        fx.client.get("/nope", &[]).unwrap(),
        fx.client.get("/api/session", &[]).unwrap(),
        fx.client.send("OPTIONS", "/x", &[], None).unwrap(),
    ];

    // THEN each carries the security headers
    for reply in replies {
        assert_eq!(reply.header("Cache-Control"), "no-store", "{}", reply.status);
        assert_eq!(
            reply.header("Content-Security-Policy"),
            "default-src 'none'; frame-ancestors 'none'"
        );
        assert_eq!(reply.header("Referrer-Policy"), "no-referrer");
        assert_eq!(reply.header("X-Content-Type-Options"), "nosniff");
        assert_eq!(reply.header("X-Frame-Options"), "DENY");
    }
}

#[test]
fn given_a_json_response_when_sent_then_its_content_type_is_application_json() {
    // GIVEN a running server
    let fx = ApiFixture::new();

    // WHEN an error answer is requested
    let reply = fx.client.get("/api/session", &[]).unwrap();

    // THEN the body is the one error shape with the plain JSON content type
    assert_eq!(reply.status, 401);
    assert_eq!(reply.header("Content-Type"), "application/json");
    assert_eq!(reply.text(), r#"{"error":"authentication required"}"#);
}

#[test]
fn given_a_route_with_a_json_body_when_the_content_type_is_not_json_then_it_is_415() {
    // GIVEN a running server
    let fx = ApiFixture::new();

    // WHEN a login body arrives as text/plain
    let reply = fx
        .client
        .send(
            "POST",
            "/api/login",
            &[],
            Some(("text/plain", br#"{"login":"a","password":"b"}"#)),
        )
        .unwrap();

    // THEN it is 415 with the C++ message
    assert_eq!(reply.status, 415);
    assert_eq!(reply.text(), r#"{"error":"Content-Type must be application/json"}"#);
}

#[test]
fn given_malformed_json_when_posted_then_it_is_400_with_the_nlohmann_message() {
    // GIVEN a running server
    let fx = ApiFixture::new();

    // WHEN a login body is not JSON
    let reply = fx.client.post_json("/api/login", &[], "{not json").unwrap();

    // THEN it is 400 with nlohmann/json 3.12.0's parse error text, word for word
    assert_eq!(reply.status, 400);
    assert_eq!(
        reply.json()["error"],
        "[json.exception.parse_error.101] parse error at line 1, column 3: syntax error while parsing object key - invalid literal; last read: '{no'; expected string literal"
    );
}

#[test]
fn given_a_json_body_with_a_missing_field_when_posted_then_it_is_400_naming_the_key() {
    // GIVEN a running server
    let fx = ApiFixture::new();

    // WHEN a login body lacks the password
    let reply = fx.client.post_json("/api/login", &[], r#"{"login":"a"}"#).unwrap();

    // THEN it is 400 with nlohmann's out_of_range text
    assert_eq!(reply.status, 400);
    assert_eq!(
        reply.text(),
        r#"{"error":"[json.exception.out_of_range.403] key 'password' not found"}"#
    );
}

#[test]
fn given_a_request_target_over_8192_bytes_when_sent_then_it_is_414() {
    // GIVEN a running server
    let fx = ApiFixture::new();

    // WHEN a request target is longer than 8192 bytes
    let reply = fx.client.get(&format!("/api/{}", "a".repeat(9000)), &[]).unwrap();

    // THEN it is 414
    assert_eq!(reply.status, 414);
}

#[test]
fn given_an_encoded_path_when_requested_then_it_is_decoded_before_routing() {
    // GIVEN a running server
    let fx = ApiFixture::new();

    // WHEN a route is requested with an escaped character
    let reply = fx.client.get("/api/sess%69on", &[]).unwrap();

    // THEN it reaches the route (401: no session) instead of 404
    assert_eq!(reply.status, 401);
}

/// The largest body the API reads (docs/adr/0013).
const MAX_BODY_BYTES: usize = 1024 * 1024;

#[test]
fn given_a_declared_body_over_1_mib_when_its_head_is_sent_then_it_is_413_without_waiting_for_the_body() {
    // GIVEN a running server
    let fx = ApiFixture::new();
    let mut stream = TcpStream::connect(("127.0.0.1", fx.api.port())).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();

    // WHEN a request declares one byte more than 1 MiB and sends none of it
    let head = format!(
        "POST /api/login HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        MAX_BODY_BYTES + 1
    );
    stream.write_all(head.as_bytes()).unwrap();

    // THEN it is refused with 413 at once, not after the 5-second read timeout
    let (head, _) = read_response(&mut stream).expect("a response within 3 seconds");
    assert!(head.starts_with("HTTP/1.1 413"), "{head}");
}

#[test]
fn given_a_chunked_body_over_1_mib_when_it_is_sent_then_it_is_413() {
    // GIVEN a running server
    let fx = ApiFixture::new();
    let mut stream = TcpStream::connect(("127.0.0.1", fx.api.port())).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();

    // WHEN a chunked body without a declared length grows past 1 MiB
    stream
        .write_all(b"POST /api/login HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n")
        .unwrap();
    let chunk = vec![b' '; 64 * 1024];
    for _ in 0..(MAX_BODY_BYTES / chunk.len() + 1) {
        let mut framed = format!("{:x}\r\n", chunk.len()).into_bytes();
        framed.extend_from_slice(&chunk);
        framed.extend_from_slice(b"\r\n");
        if stream.write_all(&framed).is_err() {
            break; // the server may close once it has refused the body
        }
    }
    let _ = stream.write_all(b"0\r\n\r\n");

    // THEN it is refused with 413
    let (head, _) = read_response(&mut stream).expect("a response");
    assert!(head.starts_with("HTTP/1.1 413"), "{head}");
}

#[test]
fn given_a_body_of_exactly_1_mib_when_it_is_sent_then_it_reaches_the_route() {
    // GIVEN a running server
    let fx = ApiFixture::new();

    // WHEN a login body is exactly 1 MiB: an empty object padded with spaces
    let body = format!("{}{{}}", " ".repeat(MAX_BODY_BYTES - 2));
    let reply = fx.client.post_json("/api/login", &[], &body).unwrap();

    // THEN the route reads it and answers that the login is missing
    assert_eq!(reply.status, 400);
    assert_eq!(
        reply.text(),
        r#"{"error":"[json.exception.out_of_range.403] key 'login' not found"}"#
    );
}

#[test]
fn given_a_large_run_of_whitespace_before_bad_json_when_posted_then_the_error_shows_only_a_short_tail() {
    // GIVEN a running server
    let fx = ApiFixture::new();

    // WHEN a login body is half a mebibyte of line breaks and then a stray letter
    let body = format!("{}x", "\n".repeat(512 * 1024));
    let reply = fx.client.post_json("/api/login", &[], &body).unwrap();

    // THEN it is 400 with nlohmann's message, showing only the end of what was read
    assert_eq!(reply.status, 400);
    let error = reply.json()["error"].as_str().unwrap_or_default().to_string();
    assert!(
        error.starts_with("[json.exception.parse_error.101] parse error at line 524289, column 1: syntax error while parsing value - invalid literal; last read: '..."),
        "{}",
        &error[..error.len().min(300)]
    );
    assert!(
        error.ends_with("<U+000A><U+000A>x'"),
        "the message does not end with what was read last"
    );
    assert!(error.len() < 2048, "the message is {} bytes long", error.len());
}

/// The API's connection limit: cpp-httplib's pool at its largest
/// (4 * max(8, cores - 1)), which serves one connection per thread.
fn connection_limit() -> usize {
    let cpus = std::thread::available_parallelism().map_or(0, usize::from);
    4 * std::cmp::max(8, cpus.saturating_sub(1))
}

#[test]
fn given_every_connection_slot_held_when_another_client_sends_a_request_then_it_is_served_once_a_slot_frees() {
    // GIVEN clients holding as many open connections as the server serves at once
    let fx = ApiFixture::new();
    let mut held: Vec<TcpStream> = (0..connection_limit())
        .map(|_| TcpStream::connect(("127.0.0.1", fx.api.port())).unwrap())
        .collect();
    // Each held connection has started a request, so none is idle.
    for stream in &mut held {
        stream
            .write_all(b"GET /api/session HTTP/1.1\r\nHost: 127.0.0.1\r\n")
            .unwrap();
    }

    // WHEN one more client sends a whole request
    let mut extra = TcpStream::connect(("127.0.0.1", fx.api.port())).unwrap();
    extra
        .write_all(b"GET /api/session HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .unwrap();

    // THEN it is not served while every slot is held
    extra.set_read_timeout(Some(Duration::from_millis(1500))).unwrap();
    let mut byte = [0u8; 1];
    let early = extra.read(&mut byte);
    assert!(
        matches!(&early, Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)),
        "the request was answered while every connection slot was held: {early:?}"
    );

    // AND it is served once one held connection closes
    drop(held.pop());
    extra.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let (head, _) = read_response(&mut extra).expect("a response once a slot is free");
    assert!(head.starts_with("HTTP/1.1 401"), "{head}");
}

/// Reads one response from a kept-alive connection (Content-Length framing).
fn read_response(stream: &mut TcpStream) -> Option<(String, Vec<u8>)> {
    let mut raw = Vec::new();
    let mut byte = [0u8; 1];
    while !raw.ends_with(b"\r\n\r\n") {
        if stream.read(&mut byte).ok()? == 0 {
            return None;
        }
        raw.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&raw).into_owned();
    let length = head
        .lines()
        .find_map(|line| {
            line.to_ascii_lowercase()
                .strip_prefix("content-length:")
                .map(|v| v.trim().parse::<usize>().unwrap_or(0))
        })
        .unwrap_or(0);
    let mut body = vec![0u8; length];
    stream.read_exact(&mut body).ok()?;
    Some((head, body))
}

#[test]
fn given_a_kept_alive_connection_when_100_requests_are_served_then_the_100th_answers_connection_close() {
    // GIVEN a connection that stays open between requests
    let fx = ApiFixture::new();
    let mut stream = TcpStream::connect(("127.0.0.1", fx.api.port())).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    // Logout answers 200 even without a session; an error status would close the connection.
    let request = b"POST /api/logout HTTP/1.1
Host: 127.0.0.1
Content-Length: 0

";

    // WHEN requests are sent one after the other on it
    let mut heads = Vec::new();
    for _ in 0..100 {
        stream.write_all(request).unwrap();
        let (head, _) = read_response(&mut stream).expect("a response");
        heads.push(head);
    }

    // THEN the first 99 are kept alive with cpp-httplib's Keep-Alive header, and the 100th closes
    for head in &heads[..99] {
        assert!(
            head.to_ascii_lowercase().contains("keep-alive: timeout=5, max=100"),
            "{head}"
        );
        assert!(!head.to_ascii_lowercase().contains("connection: close"), "{head}");
    }
    assert!(
        heads[99].to_ascii_lowercase().contains("connection: close"),
        "{}",
        heads[99]
    );
}

#[test]
fn given_a_client_that_asks_for_connection_close_when_answered_then_the_response_says_close() {
    // GIVEN a running server
    let fx = ApiFixture::new();

    // WHEN a request carries Connection: close (the test client always does)
    let reply = fx.client.get("/api/session", &[]).unwrap();

    // THEN the response is closed too
    assert_eq!(reply.header("Connection"), "close");
}

#[test]
fn given_a_request_with_a_header_line_over_8192_bytes_when_sent_then_it_is_400_without_a_body_and_closes() {
    // GIVEN a running server
    let fx = ApiFixture::new();

    // WHEN a header line exceeds cpp-httplib's 8192 bytes
    let long = "a".repeat(8200);
    let reply = fx.client.get("/api/session", &[("X-Long", long.as_str())]).unwrap();

    // THEN it is 400 with no body and the connection is closed
    assert_eq!(reply.status, 400);
    assert!(reply.body.is_empty());
    assert_eq!(reply.header("Connection"), "close");
}

#[test]
fn given_a_request_with_more_than_100_headers_when_sent_then_it_is_400_without_a_body_and_closes() {
    // GIVEN a running server
    let fx = ApiFixture::new();

    // WHEN a request carries 101 headers besides Host and Connection
    let names: Vec<String> = (0..101).map(|i| format!("X-H{i}")).collect();
    let headers: Vec<(&str, &str)> = names.iter().map(|n| (n.as_str(), "v")).collect();
    let reply = fx.client.get("/api/session", &headers).unwrap();

    // THEN it is 400 with no body and the connection is closed
    assert_eq!(reply.status, 400);
    assert!(reply.body.is_empty());
    assert_eq!(reply.header("Connection"), "close");
}

#[test]
fn given_a_request_with_99_extra_headers_when_sent_then_it_is_served() {
    // GIVEN a running server
    let fx = ApiFixture::new();

    // WHEN the request has 98 extra headers (100 with Host and Connection)
    let names: Vec<String> = (0..98).map(|i| format!("X-H{i}")).collect();
    let headers: Vec<(&str, &str)> = names.iter().map(|n| (n.as_str(), "v")).collect();
    let reply = fx.client.get("/api/session", &headers).unwrap();

    // THEN it is routed (401: no session)
    assert_eq!(reply.status, 401);
}

#[test]
fn given_a_header_block_of_nearly_800_kib_within_the_per_line_and_count_limits_when_sent_then_it_is_served() {
    // GIVEN a running server
    let fx = ApiFixture::new();

    // WHEN 98 extra header lines (100 with Host and Connection) are each just
    // under cpp-httplib's 8192 bytes: it limited lines and their count, not the
    // header block as a whole
    let value = "v".repeat(8100);
    let names: Vec<String> = (0..98).map(|i| format!("X-H{i}")).collect();
    let headers: Vec<(&str, &str)> = names.iter().map(|n| (n.as_str(), value.as_str())).collect();
    let reply = fx.client.get("/api/session", &headers).unwrap();

    // THEN it is routed (401: no session)
    assert_eq!(reply.status, 401);
}

#[test]
fn given_any_response_when_sent_then_there_is_no_server_header() {
    // GIVEN a running server
    let fx = ApiFixture::new();

    // WHEN a response arrives
    let reply = fx.client.get("/api/session", &[]).unwrap();

    // THEN, as with cpp-httplib 0.63, it has no Server header
    assert!(!reply.has_header("Server"));
}

#[test]
fn given_an_error_response_when_sent_then_the_connection_is_closed_like_httplib() {
    // GIVEN a running server
    let fx = ApiFixture::new();

    // WHEN a 4xx answer is produced
    let reply = fx.client.get("/api/session", &[]).unwrap();

    // THEN it says Connection: close (httplib closes after any status >= 400)
    assert_eq!(reply.status, 401);
    assert_eq!(reply.header("Connection"), "close");
}

#[test]
fn given_a_head_request_when_answered_then_accept_ranges_bytes_is_added() {
    // GIVEN a running server
    let fx = ApiFixture::new();

    // WHEN HEAD is sent
    let reply = fx.client.send("HEAD", "/api/session", &[], None).unwrap();

    // THEN the response carries httplib's Accept-Ranges header
    assert_eq!(reply.header("Accept-Ranges"), "bytes");
}

// ── Login from another origin (PR #203 review) ───────────────────────────────

#[test]
fn given_the_default_admin_when_a_browser_on_another_origin_posts_their_credentials_then_it_is_403_without_a_session() {
    // GIVEN a running server with the default admin
    let fx = ApiFixture::new();

    // WHEN a page on another origin posts the right credentials to the login route
    let reply = fx
        .client
        .send(
            "POST",
            "/api/login",
            &[("Origin", "http://evil.example")],
            Some((
                "application/json",
                format!(r#"{{"login":"thewatcher","password":"{INITIAL_ADMIN_PASSWORD}"}}"#).as_bytes(),
            )),
        )
        .unwrap();

    // THEN it is refused before the credentials are checked, and no session cookie is set
    assert_eq!(reply.status, 403);
    assert_eq!(reply.text(), r#"{"error":"cross-origin request rejected"}"#);
    assert!(!reply.has_header("Set-Cookie"));
}

#[test]
fn given_the_default_admin_when_the_dashboard_on_the_api_origin_logs_in_then_it_gets_a_session() {
    // GIVEN a running server with the default admin, whose password is no longer the default
    let fx = ApiFixture::new();
    fx.use_admin_password();
    let origin = format!("http://127.0.0.1:{}", fx.api.port());

    // WHEN the dashboard served from the API's own origin logs in
    let body = json!({ "login": "thewatcher", "password": ADMIN_PASSWORD }).to_string();
    let reply = fx
        .client
        .send(
            "POST",
            "/api/login",
            &[("Origin", origin.as_str())],
            Some(("application/json", body.as_bytes())),
        )
        .unwrap();

    // THEN it is signed in
    assert_eq!(reply.status, 200);
    assert!(reply.header("Set-Cookie").starts_with("tw_session="));
}

// ── Duplicate Content-Type (PR #203 review) ──────────────────────────────────

#[test]
fn given_a_route_with_a_json_body_when_a_second_content_type_header_is_not_json_then_it_is_415() {
    // GIVEN a running server
    let fx = ApiFixture::new();

    // WHEN a login arrives with a JSON Content-Type followed by a text/plain one
    let reply = fx
        .client
        .send(
            "POST",
            "/api/login",
            // The listed header is written first, the body's after it.
            &[("Content-Type", "application/json")],
            Some(("text/plain", br#"{"login":"a","password":"b"}"#)),
        )
        .unwrap();

    // THEN the conflicting media types are refused like a non-JSON one
    assert_eq!(reply.status, 415);
    assert_eq!(reply.text(), r#"{"error":"Content-Type must be application/json"}"#);
}

#[test]
fn given_a_route_with_a_json_body_when_its_only_content_type_header_is_empty_then_the_body_is_read_as_json() {
    // GIVEN a running server
    let fx = ApiFixture::new();

    // WHEN a login arrives with one Content-Type header whose value is empty
    let reply = fx
        .client
        .send(
            "POST",
            "/api/login",
            &[],
            Some(("", br#"{"login":"a","password":"b"}"#)),
        )
        .unwrap();

    // THEN it is read as a missing header, as cpp-httplib's
    // get_header_value("Content-Type") gave "" for both: the login is checked (401)
    assert_eq!(reply.status, 401);
}

#[test]
fn given_a_route_with_a_json_body_when_a_second_content_type_header_is_empty_then_it_is_415() {
    // GIVEN a running server
    let fx = ApiFixture::new();

    // WHEN a login arrives with a JSON Content-Type followed by an empty one
    let reply = fx
        .client
        .send(
            "POST",
            "/api/login",
            // The listed header is written first, the body's (empty) after it.
            &[("Content-Type", "application/json")],
            Some(("", br#"{"login":"a","password":"b"}"#)),
        )
        .unwrap();

    // THEN two Content-Type headers are refused whatever the second one holds
    assert_eq!(reply.status, 415);
    assert_eq!(reply.text(), r#"{"error":"Content-Type must be application/json"}"#);
}
