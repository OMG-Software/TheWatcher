//! ZeroMQ socket settings shared by enrollment and the data plane (port of
//! `common/zmq_limits.hpp`, `common/zmq_liveness.hpp` and
//! `common/zmq_retry.hpp`).

// SEC-02: hard bounds on inbound ZeroMQ messages. libzmq buffers each message
// in full before the application sees it, so without a cap any host that can
// reach a socket can exhaust RAM with a single message. Enrollment messages
// are a few hundred bytes; data-plane frames carry `SystemMetrics`.
pub const ENROLL_MAX_MESSAGE_BYTES: i64 = 64 * 1024;
pub const DATA_PLANE_MAX_MESSAGE_BYTES: i64 = 4 * 1024 * 1024;

/// `ZMQ_HANDSHAKE_IVL`: how long a peer may take to complete the connection
/// handshake before it is dropped.
pub const HANDSHAKE_IVL_MS: i32 = 10_000;

/// How long the server may take to send an enrollment reply (`ZMQ_SNDTIMEO`
/// on its REP socket), so a client that never reads the reply cannot block the
/// data-plane thread. The agent has no use for it.
pub const ENROLL_SEND_TIMEOUT_MS: i32 = 5_000;

/// How many enrollment messages one peer may have queued on the server's REP
/// socket (`ZMQ_RCVHWM`). Anyone can reach that socket; libzmq's default of
/// 1000 would let each connection queue about 64 MB before a request is read.
/// A full queue stops libzmq reading that connection, losing nothing, and a
/// REQ client sends one request at a time.
pub const ENROLL_RECEIVE_HWM: i32 = 4;

// Issue #143: ZMTP heartbeats. Each side pings after `HEARTBEAT_IVL_MS` of
// silence and drops the connection when no reply arrives within
// `HEARTBEAT_TIMEOUT_MS`; the TTL tells the peer to drop us after the same
// time without traffic. libzmq's I/O thread answers them, so a busy
// application thread does not trigger a drop.
pub const HEARTBEAT_IVL_MS: i32 = 10_000;
pub const HEARTBEAT_TIMEOUT_MS: i32 = 30_000;
pub const HEARTBEAT_TTL_MS: i32 = 30_000;

// TCP keepalive is the second line of defence for peers without ZMTP
// heartbeats: probe after 60 s idle, every 10 s, give up after 3.
pub const TCP_KEEPALIVE_IDLE_SECONDS: i32 = 60;
pub const TCP_KEEPALIVE_INTERVAL_SECONDS: i32 = 10;
pub const TCP_KEEPALIVE_PROBES: i32 = 3;

/// Enables ZMTP heartbeats and TCP keepalive. Call it before `connect` or
/// `bind`: options apply to connections made afterwards.
pub fn apply_connection_liveness(socket: &zmq::Socket) -> zmq::Result<()> {
    socket.set_heartbeat_ivl(HEARTBEAT_IVL_MS)?;
    socket.set_heartbeat_timeout(HEARTBEAT_TIMEOUT_MS)?;
    socket.set_heartbeat_ttl(HEARTBEAT_TTL_MS)?;
    socket.set_tcp_keepalive(1)?;
    socket.set_tcp_keepalive_idle(TCP_KEEPALIVE_IDLE_SECONDS)?;
    socket.set_tcp_keepalive_intvl(TCP_KEEPALIVE_INTERVAL_SECONDS)?;
    socket.set_tcp_keepalive_cnt(TCP_KEEPALIVE_PROBES)?;
    Ok(())
}

/// Calls `operation` again whenever ZeroMQ reports `EINTR`.
///
/// A signal landing on a thread blocked in `zmq_poll`, `zmq_recv` or
/// `zmq_send` makes the call fail with `EINTR`. That is not a failure of the
/// socket, so the call is simply repeated; any other error is returned. The
/// process does not mask signals on its worker threads (see `signals.rs`), so
/// every blocking or polling ZeroMQ call goes through this. An interrupted
/// call has had no effect, so repeating it is safe.
pub fn retry_on_eintr<T>(mut operation: impl FnMut() -> zmq::Result<T>) -> zmq::Result<T> {
    loop {
        match operation() {
            Err(zmq::Error::EINTR) => {}
            result => return result,
        }
    }
}
