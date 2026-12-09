//! A persistent DEALER speaking the data-plane protocol, with or without
//! CURVE (the `AgentPeer` structs of the C++ data-plane and identity tests).

use std::time::{Duration, Instant};

use thewatcher::commands::{AckMessage, CommandMessage};
use thewatcher::crypto::{CurveKeyPair, z85_decode};
use thewatcher::metrics::SystemMetrics;
use thewatcher::proto::{self, Frame, FrameType};

use super::api::now_ms;

/// How long a CURVE handshake may take before the test gives up.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

pub struct AgentPeer {
    pub socket: zmq::Socket,
    // Kept after the socket (fields drop in declaration order) so the context
    // outlives it.
    _ctx: zmq::Context,
}

impl AgentPeer {
    /// A CURVE peer for the server at `bind_address` with public key
    /// `server_public_key`. An empty `routing_id` lets the server's ROUTER
    /// generate one, as the agent does since issue #141. Returns once the
    /// handshake has succeeded, so what the peer sends next is not lost to a
    /// connection that is still being set up.
    pub fn connect(bind_address: &str, server_public_key: &str, keys: &CurveKeyPair, routing_id: &str) -> Self {
        let ctx = zmq::Context::new();
        let socket = ctx.socket(zmq::DEALER).expect("create a DEALER");
        socket.set_linger(0).expect("set linger");
        if !routing_id.is_empty() {
            socket.set_identity(routing_id.as_bytes()).expect("set the routing id");
        }
        let server_key = z85_decode(server_public_key).expect("a valid server public key");
        let public_key = z85_decode(&keys.public_key_z85).expect("a valid agent public key");
        let secret_key = z85_decode(&keys.secret_key_z85).expect("a valid agent secret key");
        socket.set_curve_serverkey(&server_key).expect("set the server key");
        socket.set_curve_publickey(&public_key).expect("set the public key");
        socket.set_curve_secretkey(&secret_key).expect("set the secret key");
        let monitor_endpoint = format!("inproc://peer-monitor-{:p}", &socket);
        socket
            .monitor(&monitor_endpoint, zmq::SocketEvent::HANDSHAKE_SUCCEEDED as i32)
            .expect("monitor the handshake");
        let monitor = ctx.socket(zmq::PAIR).expect("create the monitor socket");
        monitor.set_linger(0).expect("set linger");
        monitor.connect(&monitor_endpoint).expect("connect the monitor");
        socket.connect(bind_address).expect("connect to the ROUTER");

        let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            assert!(
                !remaining.is_zero(),
                "the CURVE handshake with {bind_address} did not finish within {HANDSHAKE_TIMEOUT:?}"
            );
            monitor
                .set_rcvtimeo(i32::try_from(remaining.as_millis()).unwrap_or(i32::MAX))
                .expect("set the monitor timeout");
            // A monitor event is two frames: [event u16][value u32] and the endpoint.
            if let Ok(event) = monitor.recv_bytes(0) {
                let _endpoint = monitor.recv_bytes(0);
                let code = event.get(..2).map_or(0, |code| u16::from_le_bytes([code[0], code[1]]));
                if code == zmq::SocketEvent::HANDSHAKE_SUCCEEDED as u16 {
                    break;
                }
            }
        }
        // Stop monitoring: the events are of no further use.
        let _ = socket.monitor("", 0);
        Self { socket, _ctx: ctx }
    }

    /// A peer without CURVE, for a server that has no keys.
    pub fn connect_plain(bind_address: &str, routing_id: &str) -> Self {
        let ctx = zmq::Context::new();
        let socket = ctx.socket(zmq::DEALER).expect("create a DEALER");
        socket.set_linger(0).expect("set linger");
        if !routing_id.is_empty() {
            socket.set_identity(routing_id.as_bytes()).expect("set the routing id");
        }
        socket.connect(bind_address).expect("connect to the ROUTER");
        Self { socket, _ctx: ctx }
    }

    /// Sends one frame of `frame_type` claiming `agent_id`, stamped with
    /// `timestamp_ms` (0 means the current time).
    pub fn send_frame(&self, agent_id: &str, frame_type: FrameType, payload: Vec<u8>, timestamp_ms: i64) {
        let frame = Frame {
            frame_type: frame_type as u8,
            agent_id: agent_id.to_string(),
            timestamp_ms: if timestamp_ms != 0 { timestamp_ms } else { now_ms() },
            payload,
            ..Frame::default()
        };
        let encoded = proto::encode_frame(&frame);
        self.socket.send(&[][..], zmq::SNDMORE).expect("send the delimiter");
        self.socket.send(&encoded[..], 0).expect("send the frame");
    }

    pub fn send(&self, agent_id: &str, frame_type: FrameType, payload: Vec<u8>) {
        self.send_frame(agent_id, frame_type, payload, 0);
    }

    pub fn send_metrics(&self, agent_id: &str, metrics: &SystemMetrics) {
        self.send(agent_id, FrameType::Metrics, proto::pack(metrics));
    }

    pub fn send_cpu(&self, agent_id: &str, cpu_percent: f64) {
        self.send_cpu_at(agent_id, cpu_percent, 0);
    }

    /// As [`send_cpu`](Self::send_cpu) with an agent-supplied frame timestamp
    /// (SEC-07 forges one).
    pub fn send_cpu_at(&self, agent_id: &str, cpu_percent: f64, frame_timestamp_ms: i64) {
        let mut metrics = SystemMetrics::default();
        metrics.cpu.usage_percent = cpu_percent;
        metrics.hostname = "data-plane-host".to_string();
        metrics.platform = "linux".to_string();
        metrics.uptime_seconds = 60.0;
        self.send_frame(agent_id, FrameType::Metrics, proto::pack(&metrics), frame_timestamp_ms);
    }

    pub fn send_ack(&self, agent_id: &str, command: &CommandMessage, success: bool, message: &str) {
        let ack = AckMessage {
            command_id: command.command_id.clone(),
            success,
            message: message.to_string(),
        };
        self.send(agent_id, FrameType::CommandAck, proto::pack(&ack));
    }

    /// Waits up to `timeout` for one frame from the server; the DEALER
    /// receives `[empty][payload]`. `None` on timeout.
    pub fn receive(&self, timeout: Duration) -> Option<Frame> {
        self.socket
            .set_rcvtimeo(i32::try_from(timeout.as_millis()).unwrap_or(i32::MAX))
            .expect("set the receive timeout");
        self.socket.recv_bytes(0).ok()?;
        if !self.socket.get_rcvmore().ok()? {
            return None;
        }
        let payload = self.socket.recv_bytes(0).ok()?;
        proto::decode_frame(&payload).ok()
    }
}
