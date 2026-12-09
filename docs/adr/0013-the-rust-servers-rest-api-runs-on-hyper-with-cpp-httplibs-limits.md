# ADR-0013: The Rust server's REST API runs on hyper with cpp-httplib's limits

Status: Accepted
Date: 2026-12-08

## Context

The C++ server served its REST API with cpp-httplib 0.63.0: a blocking server
with a thread pool, its own router, and limits compiled in as defaults. Clients
of the API (the dashboard, scripts, reverse proxies in front of it,
docs/reverse-proxy.md) have only ever seen those limits and answers, and nothing
in `server/api.cpp` mentions them. Read from the 0.63.0 source on 2026-12-08:

- read, write and keep-alive timeouts of 5 s; at most 100 requests on one
  connection;
- a request line over 8192 bytes is a 414; a header line over 8192 bytes or more
  than 100 headers is a 400 with an empty body and a closed connection; a body
  over 100 MiB is a 413;
- `Connection: close` on every response with a status of 400 or more; no
  `Server` header; `Accept-Ranges: bytes` on HEAD responses;
- an unknown path or a known path with another method is a 404 with an empty
  body (no 405);
- a pool of max(8, cores - 1) threads that grows to four times that.

The server's own outbound HTTP, webhook and report delivery, used
`httplib::Client`: plain `http://` only (docs/configuration.md), no redirects
(httplib's default), one timeout for connect, read and write.

The rewrite is a direct replacement
([ADR-0010](0010-the-server-is-written-in-rust-for-linux-and-windows.md)).

## Decision

- The API is an HTTP/1.1 server on hyper 1 (`http1` only), on a small tokio
  runtime that the API server owns (`server-rs/src/api/server.rs`). The
  handlers stay synchronous, as in the C++ (`fn(&Api, &Request, &mut Response)`),
  and run on tokio's blocking pool, capped at 4 * max(8, cores - 1) so the store
  never stalls the I/O threads.
- Routing is the server's own (`api/router.rs`): httplib-style paths with `:id`
  parameters, and the httplib answer for anything unmatched.
- Every limit and answer listed above is reproduced and pinned by tests in
  `server-rs/tests/api_framework.rs`, except where the server is tighter:
  - **A body is at most 1 MiB** (`413` above), and it must arrive whole within
    30 s besides the 5 s allowed between two of its chunks (`408` otherwise).
    httplib allowed 100 MiB and no overall time, so one client could hold a
    worker thread and that much memory per connection. The largest body any
    route takes, a collector config, is far below 1 MiB.
  - **At most 4 * max(8, cores - 1) connections are served at once**, as many
    as there are worker threads; a connection past that waits in the listen
    backlog until one closes. httplib's pool had the same bound: an idle
    keep-alive connection held a thread until its 5 s timeout. hyper alone
    would accept every connection.
  - **The "last read" of a JSON syntax error shows at most its last 64 bytes**,
    after `...`. nlohmann's text, which the server reproduces, held everything
    read since the last token, so a body of whitespace gave an error as large
    as the body.
- Webhooks and reports go out through a small HTTP/1.1 client on `std::net`
  (`server-rs/src/webhook.rs`): `http://` only and no redirects, as before.
  The configured timeout bounds the whole delivery, from resolving the host to
  reading the status line. httplib applied it to each step, so a receiver
  sending its answer one byte at a time could hold the delivery thread
  without end.

## Alternatives considered

- **axum (on hyper).** A router and extractors for free. Rejected: its default
  answers differ from httplib's (405 for a wrong method, extractor rejections
  with their own status codes and text bodies), so the direct replacement would
  depend on overriding each default, and every handler is written against the
  C++ request and response shapes anyway.
- **A blocking server crate, closer to httplib's thread-pool model.** Not
  evaluated in detail. hyper exposes the knobs this needs (header read timeout,
  buffer size, header count, keep-alive), and it is the HTTP implementation
  that axum, warp and tonic build on.
- **ureq or reqwest for webhooks.** ureq built without TLS and with redirects
  off would also do. Not chosen: the request is one POST with a JSON body and a
  status line to read, and a client of its own keeps httplib's details (one
  timeout for every phase, the `Host` header with the port) without configuring
  a library away from its defaults. reqwest also needs an async runtime of its
  own.

## Consequences

- The API's limits live in `api/server.rs` as constants, with the httplib
  values except the bounds above; changing one changes behaviour that clients
  may rely on, so the tests pin them.
- A future HTTPS webhook client is a new decision: today `parse_webhook_url`
  refuses anything but `http://`, as the C++ did.
- The server has two kinds of threads: the ZeroMQ loop and worker threads, and
  the API's tokio runtime with its blocking pool.
- hyper parses the request head before the server's own checks run. Its buffer
  holds the largest head httplib accepted (an 8192-byte target and 100 header
  lines of 8192 bytes), and it lets up to 200 headers through so that the
  server answers 101 to 200 headers with httplib's 400. Past those two bounds
  hyper itself answers 431 where httplib answered 400. Matching that too would
  mean reserving room for thousands of headers on every request; only a client
  already over httplib's limits sees the difference.
