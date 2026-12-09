//! Sending to one ROUTER peer without blocking (port of
//! `server/router_send.hpp`).

/// Sends `[routing id][empty delimiter][payload]` to one ROUTER peer without
/// blocking: every part uses `DONTWAIT`, so a full send queue cannot stall the
/// data plane. Returns `Ok(false)` when the queue is full, in which case the
/// command was not delivered. With `ROUTER_MANDATORY` a peer that is gone makes
/// the send fail with `EHOSTUNREACH`.
///
/// Only the routing-id part can be refused: libzmq's ROUTER checks the peer's
/// high-water mark once per message, when the routing id selects the pipe, and
/// then accepts every later part of that message (or drops the whole message
/// if the pipe has gone), so a refusal never leaves half a message on the
/// socket. The later checks are kept for any other error.
pub fn send_to_peer(router: &zmq::Socket, routing_id: &[u8], payload: &[u8]) -> zmq::Result<bool> {
    const MORE: i32 = zmq::SNDMORE | zmq::DONTWAIT;
    if !accepted(router.send(routing_id, MORE))? {
        return Ok(false);
    }
    if !accepted(router.send(&[][..], MORE))? {
        return Ok(false);
    }
    accepted(router.send(payload, zmq::DONTWAIT))
}

/// `Ok(true)` when the part was queued, `Ok(false)` when the queue is full
/// (`EAGAIN`), the error for anything else.
fn accepted(result: zmq::Result<()>) -> zmq::Result<bool> {
    match result {
        Ok(()) => Ok(true),
        Err(zmq::Error::EAGAIN) => Ok(false),
        Err(error) => Err(error),
    }
}
