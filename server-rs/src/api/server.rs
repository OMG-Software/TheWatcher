//! The HTTP server: hyper's HTTP/1 on tokio, reproducing what clients saw from
//! cpp-httplib (the C++ server used its defaults for everything below).
//!
//! - Reads time out after 5 seconds: the request head (also while a kept-alive
//!   connection waits for its next request) and each chunk of a body. So do
//!   writes: a client that takes no response bytes for 5 seconds is cut off.
//! - A connection serves at most 100 requests, then answers `Connection: close`;
//!   kept-alive responses carry `Keep-Alive: timeout=5, max=100`.
//! - The request line may be at most 8192 bytes (414 above).
//! - Two bounds are tighter than httplib's (docs/adr/0013): a body is at most
//!   1 MiB (413 above; httplib allowed 100 MiB) and must arrive whole within
//!   30 seconds (408 after), and the server serves as many connections at once
//!   as httplib's pool had threads, leaving the rest waiting to be accepted.
//! - A path no route matches is a 404 with no body, whatever the method; OPTIONS
//!   is 204 for every path; HEAD runs the GET handler and drops the body.
//! - Handlers are synchronous and run on the blocking pool, so the (blocking)
//!   store never stalls the I/O threads.

use std::convert::Infallible;
use std::net::{SocketAddr, TcpListener, ToSocketAddrs};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::Context;
use http_body_util::{BodyExt, Full};
use hyper::body::{Buf, Bytes, Incoming};
use hyper::header::{HeaderName, HeaderValue};
use hyper::service::service_fn;
use hyper::{StatusCode, server::conn::http1};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::TcpStream;
use tokio::sync::{Semaphore, watch};

use super::request::{Request, split_target};
use super::response::Response;
use super::router::Routes;
use super::write_timeout::WriteTimeout;
use super::{Api, response_with_default_headers};

/// cpp-httplib's read timeout and keep-alive timeout.
const READ_TIMEOUT: Duration = Duration::from_secs(5);
/// cpp-httplib's write timeout: how long a response write may stay blocked.
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
/// Requests served on one connection before it is closed.
const KEEP_ALIVE_MAX_REQUESTS: usize = 100;
/// The longest request target accepted.
const MAX_TARGET_BYTES: usize = 8192;
/// The largest request body accepted. httplib allowed 100 MiB, but every body
/// is held in memory before its route runs, and no route needs more than a few
/// hundred KiB (64 KiB of runbook text, escaped).
const MAX_BODY_BYTES: u64 = 1024 * 1024;
/// How long a whole body may take to arrive, however slowly its bytes come.
const BODY_DEADLINE: Duration = Duration::from_secs(30);
/// cpp-httplib's header limits: bytes per header line (with its CRLF) and header count.
const HEADER_MAX_LENGTH: usize = 8192;
const HEADER_MAX_COUNT: usize = 100;
/// Largest request head hyper buffers. cpp-httplib limited the request target,
/// each header line and the number of headers, not the head as a whole, so the
/// buffer holds the largest head it accepted (plus the request line's method
/// and version). A head within it reaches `handle`, which applies httplib's
/// limits; a larger one, or one with more than twice the header count, is
/// refused by hyper itself with a 431 where httplib answered 400
/// (docs/adr/0013).
const MAX_HEAD_BYTES: usize = MAX_TARGET_BYTES + 1024 + HEADER_MAX_COUNT * HEADER_MAX_LENGTH;

/// Cap of concurrently running handlers: cpp-httplib's pool starts with
/// `max(8, hardware_concurrency - 1)` workers and grows to four times that
/// (`CPPHTTPLIB_THREAD_POOL_MAX_COUNT`).
fn max_blocking_threads() -> usize {
    let cpus = std::thread::available_parallelism().map_or(0, usize::from);
    4 * std::cmp::max(8, cpus.saturating_sub(1))
}

/// Connections served at once: one per thread of httplib's pool at its largest,
/// which served a connection per thread. Others wait in the listen backlog.
fn max_connections() -> usize {
    max_blocking_threads()
}

/// What every connection shares.
pub(crate) struct Shared {
    pub api: Arc<Api>,
    pub routes: Arc<Routes>,
}

/// Binds `host:port` synchronously. Tries every address the host resolves to.
pub(crate) fn bind(host: &str, port: u16) -> anyhow::Result<TcpListener> {
    let failure = || format!("Failed to bind REST API on {host}:{port}");
    let addresses: Vec<SocketAddr> = (host, port).to_socket_addrs().with_context(failure)?.collect();
    let mut last_error = None;
    for address in addresses {
        match TcpListener::bind(address) {
            Ok(listener) => {
                listener.set_nonblocking(true).with_context(failure)?;
                return Ok(listener);
            }
            Err(error) => last_error = Some(error),
        }
    }
    log::error!("Failed to listen on {host}:{port}");
    match last_error {
        Some(error) => Err(error).with_context(failure),
        None => Err(anyhow::anyhow!("{} (no address)", failure())),
    }
}

pub(crate) fn build_runtime() -> anyhow::Result<tokio::runtime::Runtime> {
    Ok(tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(max_blocking_threads())
        .thread_name("api")
        .enable_all()
        .build()?)
}

/// Accepts connections until told to stop, at most `max_connections()` open at
/// once: a connection is accepted only when a slot is free.
pub(crate) async fn accept_loop(
    listener: tokio::net::TcpListener,
    shared: Arc<Shared>,
    mut shutdown: watch::Receiver<bool>,
) {
    let slots = Arc::new(Semaphore::new(max_connections()));
    loop {
        let slot = tokio::select! {
            _ = shutdown.changed() => return,
            slot = Arc::clone(&slots).acquire_owned() => match slot {
                Ok(slot) => slot,
                Err(_) => return,
            },
        };
        tokio::select! {
            _ = shutdown.changed() => return,
            accepted = listener.accept() => match accepted {
                Ok((stream, peer)) => {
                    let connection = serve_connection(stream, peer, Arc::clone(&shared), shutdown.clone());
                    tokio::spawn(async move {
                        connection.await;
                        drop(slot);
                    });
                }
                Err(error) => {
                    log::warn!("Accepting an API connection failed: {error}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            },
        }
    }
}

async fn serve_connection(
    stream: TcpStream,
    peer: SocketAddr,
    shared: Arc<Shared>,
    mut shutdown: watch::Receiver<bool>,
) {
    let _ = stream.set_nodelay(true);
    let remote = peer.ip().to_string();
    let served = Arc::new(AtomicUsize::new(0));
    let service = service_fn(move |request| {
        let shared = Arc::clone(&shared);
        let remote = remote.clone();
        let served = Arc::clone(&served);
        async move { Ok::<_, Infallible>(handle(request, shared, remote, served).await) }
    });
    let connection = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(READ_TIMEOUT)
        .max_buf_size(MAX_HEAD_BYTES)
        // Let more than 100 headers reach `handle`, which answers like httplib.
        .max_headers(HEADER_MAX_COUNT * 2)
        .keep_alive(true)
        .serve_connection(TokioIo::new(WriteTimeout::new(stream, WRITE_TIMEOUT)), service);
    tokio::pin!(connection);
    tokio::select! {
        result = connection.as_mut() => {
            if let Err(error) = result {
                log::debug!("API connection ended: {error}");
            }
        }
        _ = shutdown.changed() => {
            connection.as_mut().graceful_shutdown();
            let _ = connection.await;
        }
    }
}

/// Reads a whole request body: at most `limit` bytes (413 above), 5 seconds
/// for each chunk and `deadline` for all of them (408 when either runs out).
async fn read_body<B>(mut body: B, limit: u64, deadline: Duration) -> Result<Vec<u8>, StatusCode>
where
    B: hyper::body::Body + Unpin,
{
    let reading = async move {
        let mut out = Vec::new();
        loop {
            match tokio::time::timeout(READ_TIMEOUT, body.frame()).await {
                Err(_) => return Err(StatusCode::REQUEST_TIMEOUT),
                Ok(None) => return Ok(out),
                Ok(Some(Err(_))) => return Err(StatusCode::BAD_REQUEST),
                Ok(Some(Ok(frame))) => {
                    if let Ok(mut data) = frame.into_data() {
                        if out.len() as u64 + data.remaining() as u64 > limit {
                            return Err(StatusCode::PAYLOAD_TOO_LARGE);
                        }
                        while data.has_remaining() {
                            let chunk = data.chunk();
                            let length = chunk.len();
                            out.extend_from_slice(chunk);
                            data.advance(length);
                        }
                    }
                }
            }
        }
    };
    tokio::time::timeout(deadline, reading)
        .await
        .unwrap_or(Err(StatusCode::REQUEST_TIMEOUT))
}

async fn handle(
    request: hyper::Request<Incoming>,
    shared: Arc<Shared>,
    remote: String,
    served: Arc<AtomicUsize>,
) -> hyper::Response<Full<Bytes>> {
    let close = served.fetch_add(1, Ordering::SeqCst) + 1 >= KEEP_ALIVE_MAX_REQUESTS;
    let (parts, body) = request.into_parts();
    let wants_close = parts
        .headers
        .get(hyper::header::CONNECTION)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.eq_ignore_ascii_case("close"));

    // httplib's read_headers fails on too many or too long header lines: 400
    // with no body, and the connection is closed.
    let too_many = parts.headers.len() > HEADER_MAX_COUNT;
    let too_long = parts
        .headers
        .iter()
        .any(|(name, value)| name.as_str().len() + 2 + value.len() + 2 > HEADER_MAX_LENGTH);
    if too_many || too_long {
        return to_hyper(early_response(StatusCode::BAD_REQUEST), true);
    }

    let target = parts.uri.path_and_query().map_or("/", |target| target.as_str());
    let early = |status: StatusCode| to_hyper(early_response(status), close || wants_close);
    if target.len() > MAX_TARGET_BYTES {
        return early(StatusCode::URI_TOO_LONG);
    }
    let declared = parts
        .headers
        .get(hyper::header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok());
    if declared.is_some_and(|length| length > MAX_BODY_BYTES) {
        return early(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let body = match read_body(body, MAX_BODY_BYTES, BODY_DEADLINE).await {
        Ok(body) => body,
        Err(status) => return early(status),
    };

    let is_head = parts.method == hyper::Method::HEAD;
    let (path, query) = split_target(target);
    let api_request = Request {
        method: parts.method.as_str().to_string(),
        path,
        query,
        headers: parts
            .headers
            .iter()
            .map(|(name, value)| {
                (
                    name.as_str().to_string(),
                    String::from_utf8_lossy(value.as_bytes()).into_owned(),
                )
            })
            .collect(),
        body,
        remote_addr: remote,
        path_params: Vec::new(),
    };

    let task = tokio::task::spawn_blocking(move || shared.api.dispatch(&shared.routes, api_request));
    let mut response = match task.await {
        Ok(response) => response,
        Err(error) => {
            log::warn!("A request handler task failed: {error}");
            let mut response = response_with_default_headers();
            response.set_error(500, "internal error");
            response
        }
    };
    if is_head {
        response.set_header("Accept-Ranges", "bytes");
    }
    to_hyper(response, close || wants_close)
}

/// The answer for a request the HTTP layer refuses before routing.
fn early_response(status: StatusCode) -> Response {
    let mut response = response_with_default_headers();
    response.status = status.as_u16();
    response
}

fn to_hyper(response: Response, close: bool) -> hyper::Response<Full<Bytes>> {
    // httplib: "Don't leave connections open after errors".
    let close = close || response.status >= 400;
    let status = StatusCode::from_u16(response.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut builder = hyper::Response::builder().status(status);
    if let Some(headers) = builder.headers_mut() {
        for (name, value) in &response.headers {
            if let (Ok(name), Ok(value)) = (HeaderName::from_bytes(name.as_bytes()), HeaderValue::from_str(value)) {
                headers.insert(name, value);
            }
        }
        if !response.body.is_empty() && !headers.contains_key(hyper::header::CONTENT_TYPE) {
            headers.insert(hyper::header::CONTENT_TYPE, HeaderValue::from_static("text/plain"));
        }
        if close {
            headers.insert(hyper::header::CONNECTION, HeaderValue::from_static("close"));
        } else {
            headers.insert(
                HeaderName::from_static("keep-alive"),
                HeaderValue::from_static("timeout=5, max=100"),
            );
        }
    }
    builder
        .body(Full::new(Bytes::from(response.body)))
        .unwrap_or_else(|_| hyper::Response::new(Full::new(Bytes::new())))
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;
    use std::future::Future;
    use std::pin::Pin;
    use std::task::{Context, Poll, ready};
    use std::time::Duration;

    use http_body_util::Full;
    use hyper::StatusCode;
    use hyper::body::{Body, Bytes, Frame};

    use super::read_body;

    /// A body that sends one byte every `interval`, `remaining` times.
    struct Trickle {
        interval: Duration,
        remaining: usize,
        sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    }

    impl Body for Trickle {
        type Data = Bytes;
        type Error = Infallible;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
            if self.remaining == 0 {
                return Poll::Ready(None);
            }
            let interval = self.interval;
            let sleep = self.sleep.get_or_insert_with(|| Box::pin(tokio::time::sleep(interval)));
            ready!(sleep.as_mut().poll(cx));
            self.sleep = None;
            self.remaining -= 1;
            Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"x")))))
        }
    }

    #[tokio::test]
    async fn given_a_body_that_keeps_trickling_when_the_body_deadline_passes_then_it_is_408() {
        // GIVEN a body whose every byte arrives well within the per-read timeout,
        // but which as a whole takes 5 seconds
        let body = Trickle {
            interval: Duration::from_millis(50),
            remaining: 100,
            sleep: None,
        };

        // WHEN it is read with a 300 ms deadline for the whole body
        let read = read_body(body, 1024, Duration::from_millis(300)).await;

        // THEN reading stops at the deadline with 408
        assert_eq!(read, Err(StatusCode::REQUEST_TIMEOUT));
    }

    #[tokio::test]
    async fn given_a_body_that_arrives_within_the_deadline_when_read_then_every_byte_is_returned() {
        // GIVEN a body of 5 bytes, one every 10 ms
        let body = Trickle {
            interval: Duration::from_millis(10),
            remaining: 5,
            sleep: None,
        };

        // WHEN it is read with a deadline it meets
        let read = read_body(body, 1024, Duration::from_secs(5)).await;

        // THEN all of it is returned
        assert_eq!(read, Ok(b"xxxxx".to_vec()));
    }

    #[tokio::test]
    async fn given_a_body_over_the_limit_when_read_then_it_is_413() {
        // GIVEN a body one byte over the limit
        let body = Full::new(Bytes::from(vec![b'a'; 1025]));

        // WHEN it is read with a 1024-byte limit
        let read = read_body(body, 1024, Duration::from_secs(5)).await;

        // THEN it is refused
        assert_eq!(read, Err(StatusCode::PAYLOAD_TOO_LARGE));
    }
}
