//! Scripted ZeroMQ servers for the enrollment and runtime tests (port of
//! `test_support/enroll_reply_server.hpp` and the stubs in
//! `agent_runtime_test.cpp`). Every server binds a free loopback port.
#![allow(dead_code)] // each test crate uses a different subset

use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use thewatcher::commands::{AckMessage, CommandMessage, CommandType, ConfigUpdate};
use thewatcher::config::AgentConfig;
use thewatcher::crypto::{self, CurveKeyPair, generate_curve_keypair};
use thewatcher::proto::{EnrollRequest, EnrollResponse, Frame, FrameType, decode_frame, encode_frame, pack, unpack};
use thewatcher::stop::{StopSource, StopToken};

/// A loopback endpoint where no ZeroMQ peer answers. A TCP listener holds the
/// port for as long as this lives, so no other test or process can bind it in
/// the meantime; the listener never accepts, so a ZeroMQ connection that
/// reaches it never gets a greeting and its handshake never completes.
pub struct ReservedEndpoint {
    listener: TcpListener,
    endpoint: String,
}

impl ReservedEndpoint {
    pub fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a free port");
        let port = listener.local_addr().expect("local address").port();
        Self {
            listener,
            endpoint: format!("tcp://127.0.0.1:{port}"),
        }
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// Frees the port for a test that binds it itself, and returns its
    /// endpoint. Call it right before that bind: the port can only be taken
    /// by someone else in between.
    pub fn release(self) -> String {
        drop(self.listener);
        self.endpoint
    }
}

/// Polls `condition` every `step` until it holds or `timeout` passes.
pub fn eventually(timeout: Duration, step: Duration, mut condition: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if condition() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        thread::sleep(step);
    }
}

pub fn raw_key(z85: &str) -> [u8; 32] {
    crypto::z85_decode(z85).expect("generated keys are valid z85")
}

/// A stop for tests that expect none. The agent asks until it is approved, so
/// a test whose reply gets lost fails after a while instead of never ending.
pub fn stop_after_30_s() -> StopToken {
    let source = StopSource::new();
    let token = source.token();
    thread::spawn(move || {
        thread::sleep(Duration::from_secs(30));
        source.request_stop();
    });
    token
}

/// An agent config enrolling at `enrollment_address` with fresh agent keys.
pub fn agent_config(agent_id: &str, enrollment_address: &str) -> AgentConfig {
    let keys = generate_curve_keypair().expect("agent keys");
    AgentConfig {
        agent_id: agent_id.to_string(),
        agent_public_key: keys.public_key_z85,
        agent_secret_key: keys.secret_key_z85,
        enrollment_address: enrollment_address.to_string(),
        ..AgentConfig::default()
    }
}

/// An `ENROLL_RESPONSE` frame carrying `payload`.
pub fn response_frame_bytes(agent_id: &str, payload: Vec<u8>) -> Vec<u8> {
    encode_frame(&Frame {
        frame_type: FrameType::EnrollResponse as u8,
        agent_id: agent_id.to_string(),
        payload,
        ..Frame::default()
    })
}

/// An approved reply carrying `server_public_key` and its fingerprint, or a
/// pending one. A keyless approval has an empty key and fingerprint.
pub fn enroll_response_bytes(agent_id: &str, approved: bool, server_public_key: &str) -> Vec<u8> {
    let mut response = EnrollResponse {
        approved,
        message: if approved { "approved" } else { "pending approval" }.to_string(),
        ..EnrollResponse::default()
    };
    if approved && !server_public_key.is_empty() {
        response.server_public_key_z85 = server_public_key.to_string();
        response.server_public_key_fingerprint = crypto::server_public_key_fingerprint(server_public_key);
    }
    response_frame_bytes(agent_id, pack(&response))
}

fn decode_request(bytes: &[u8]) -> EnrollRequest {
    let frame = decode_frame(bytes).expect("the agent sends a valid frame");
    unpack(&frame.payload).expect("the agent sends a valid enrollment request")
}

fn rep_socket(ctx: &zmq::Context) -> (zmq::Socket, String) {
    let rep = ctx.socket(zmq::REP).expect("rep");
    // Not 0: the scripted servers close the socket right after their last reply, and
    // ZeroMQ would drop it if it had not left yet. The agent would then ask for ever.
    rep.set_linger(5000).expect("linger");
    rep.set_rcvtimeo(3000).expect("receive timeout");
    rep.bind("tcp://127.0.0.1:*").expect("bind");
    let endpoint = rep
        .get_last_endpoint()
        .expect("last endpoint")
        .expect("endpoint is UTF-8");
    (rep, endpoint)
}

/// Binds a REP socket and answers the first request with a canned reply.
pub struct EnrollReplyServer {
    // Declared before `ctx`: the socket closes first.
    rep: Option<zmq::Socket>,
    ctx: zmq::Context,
    endpoint: String,
    requests: Arc<Mutex<Vec<EnrollRequest>>>,
    thread: Option<JoinHandle<()>>,
}

impl EnrollReplyServer {
    pub fn new() -> Self {
        let ctx = zmq::Context::new();
        let (rep, endpoint) = rep_socket(&ctx);
        Self {
            rep: Some(rep),
            ctx,
            endpoint,
            requests: Arc::default(),
            thread: None,
        }
    }

    /// The agent's enrollment address.
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// The requests received so far, decoded.
    pub fn requests(&self) -> Vec<EnrollRequest> {
        self.requests.lock().expect("requests").clone()
    }

    /// Answers one request (if one arrives within 3 s) with `reply`.
    pub fn reply_raw_once(&mut self, reply: Vec<u8>) {
        let rep = self.rep.take().expect("reply_once is called once");
        let requests = Arc::clone(&self.requests);
        self.thread = Some(thread::spawn(move || {
            let Ok(request) = rep.recv_bytes(0) else { return };
            requests.lock().expect("requests").push(decode_request(&request));
            let _ = rep.send(reply, 0);
        }));
    }

    /// Answers one request with an approval (or, with `approved` false, a
    /// pending reply). `server_public_key` may be empty for a keyless reply.
    pub fn reply_once(&mut self, agent_id: &str, approved: bool, server_public_key: &str) {
        self.reply_raw_once(enroll_response_bytes(agent_id, approved, server_public_key));
    }

    /// Waits for the reply thread to finish; does nothing if it is not running.
    pub fn join(&mut self) {
        if let Some(thread) = self.thread.take() {
            thread.join().expect("the reply thread panicked");
        }
    }
}

impl Drop for EnrollReplyServer {
    fn drop(&mut self) {
        self.join();
    }
}

/// Answers each request with the next canned raw reply, then (when given a
/// key) answers one more with a genuine approval. Raw replies model garbled or
/// foreign answers.
pub struct ScriptedEnrollServer {
    ctx: zmq::Context,
    endpoint: String,
    requests: Arc<AtomicUsize>,
    thread: Option<JoinHandle<()>>,
}

impl ScriptedEnrollServer {
    pub fn new(raw_replies: Vec<Vec<u8>>, agent_id: &str, approved_key: Option<&str>) -> Self {
        let ctx = zmq::Context::new();
        let (rep, endpoint) = rep_socket(&ctx);
        rep.set_rcvtimeo(5000).expect("receive timeout");
        let requests = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&requests);
        let final_reply = approved_key.map(|key| enroll_response_bytes(agent_id, true, key));
        let thread = thread::spawn(move || {
            for raw in raw_replies {
                if rep.recv_bytes(0).is_err() {
                    return;
                }
                counter.fetch_add(1, Ordering::SeqCst);
                let _ = rep.send(raw, 0);
            }
            if let Some(reply) = final_reply {
                if rep.recv_bytes(0).is_err() {
                    return;
                }
                counter.fetch_add(1, Ordering::SeqCst);
                let _ = rep.send(reply, 0);
            }
        });
        Self {
            ctx,
            endpoint,
            requests,
            thread: Some(thread),
        }
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// How many requests the server has answered.
    pub fn requests(&self) -> usize {
        self.requests.load(Ordering::SeqCst)
    }
}

impl Drop for ScriptedEnrollServer {
    fn drop(&mut self) {
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Approves every enrollment request without a server key (insecure mode).
pub struct EnrollmentStub {
    stop: Arc<AtomicBool>,
    endpoint: String,
    thread: Option<JoinHandle<()>>,
    _ctx: zmq::Context,
}

impl EnrollmentStub {
    /// Approves with no server key: the agent must run in insecure mode.
    pub fn new() -> Self {
        Self::with_key("")
    }

    /// Approves with `server_public_key` and its fingerprint.
    pub fn with_key(server_public_key: &str) -> Self {
        let server_public_key = server_public_key.to_string();
        let ctx = zmq::Context::new();
        let (rep, endpoint) = rep_socket(&ctx);
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let thread = thread::spawn(move || {
            while !flag.load(Ordering::SeqCst) {
                let mut items = [rep.as_poll_item(zmq::POLLIN)];
                if zmq::poll(&mut items, 50).is_err() || !items[0].is_readable() {
                    continue;
                }
                let Ok(request) = rep.recv_bytes(0) else { continue };
                let agent_id = decode_frame(&request).map(|f| f.agent_id).unwrap_or_default();
                let _ = rep.send(enroll_response_bytes(&agent_id, true, &server_public_key), 0);
            }
        });
        Self {
            stop,
            endpoint,
            thread: Some(thread),
            _ctx: ctx,
        }
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }
}

impl Drop for EnrollmentStub {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// An enrollment endpoint that accepts connections but never answers.
pub struct SilentEnrollmentStub {
    _rep: zmq::Socket,
    _ctx: zmq::Context,
    endpoint: String,
}

impl SilentEnrollmentStub {
    pub fn new() -> Self {
        let ctx = zmq::Context::new();
        let (rep, endpoint) = rep_socket(&ctx);
        Self {
            _rep: rep,
            _ctx: ctx,
            endpoint,
        }
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }
}

/// An unauthenticated ROUTER standing in for the server's data plane. Used
/// from the test thread only.
pub struct DataStub {
    router: zmq::Socket,
    _ctx: zmq::Context,
    endpoint: String,
    identity: Vec<u8>,
    frames: Vec<Frame>,
    commands: u32,
}

impl DataStub {
    /// A plain (unencrypted) server.
    pub fn new() -> Self {
        Self::bind(None)
    }

    /// A CURVE server with `keys`; only agents that know its public key connect.
    pub fn curve(keys: &CurveKeyPair) -> Self {
        Self::bind(Some(keys))
    }

    fn bind(keys: Option<&CurveKeyPair>) -> Self {
        let ctx = zmq::Context::new();
        let router = ctx.socket(zmq::ROUTER).expect("router");
        router.set_linger(0).expect("linger");
        if let Some(keys) = keys {
            router.set_curve_server(true).expect("curve server");
            router
                .set_curve_secretkey(&raw_key(&keys.secret_key_z85))
                .expect("server secret key");
        }
        router.bind("tcp://127.0.0.1:*").expect("bind");
        let endpoint = router
            .get_last_endpoint()
            .expect("last endpoint")
            .expect("endpoint is UTF-8");
        Self {
            router,
            _ctx: ctx,
            endpoint,
            identity: Vec::new(),
            frames: Vec::new(),
            commands: 0,
        }
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// Reads whatever arrives within `wait`.
    pub fn pump(&mut self, wait: Duration) {
        let mut timeout = i64::try_from(wait.as_millis()).unwrap_or(i64::MAX);
        loop {
            let mut items = [self.router.as_poll_item(zmq::POLLIN)];
            if zmq::poll(&mut items, timeout).is_err() || !items[0].is_readable() {
                return;
            }
            let Ok(parts) = self.router.recv_multipart(0) else {
                return;
            };
            if let [identity, _delimiter, payload] = parts.as_slice() {
                self.identity.clone_from(identity);
                self.frames
                    .push(decode_frame(payload).expect("the agent sends valid frames"));
            }
            timeout = 0;
        }
    }

    /// Reads everything that arrives during the next `duration`.
    pub fn observe(&mut self, duration: Duration) {
        self.wait_for(duration, |_| false);
    }

    /// Pumps until `condition` holds or `timeout` passes.
    pub fn wait_for(&mut self, timeout: Duration, mut condition: impl FnMut(&Self) -> bool) -> bool {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if condition(self) {
                return true;
            }
            self.pump(Duration::from_millis(20));
        }
        condition(self)
    }

    pub fn count(&self, frame_type: FrameType) -> usize {
        self.frames.iter().filter(|f| f.frame_type == frame_type as u8).count()
    }

    pub fn frames_of(&self, frame_type: FrameType) -> Vec<Frame> {
        self.frames
            .iter()
            .filter(|f| f.frame_type == frame_type as u8)
            .cloned()
            .collect()
    }

    pub fn acks(&self) -> Vec<AckMessage> {
        self.frames
            .iter()
            .filter(|f| f.frame_type == FrameType::CommandAck as u8)
            .map(|f| unpack(&f.payload).expect("a valid ack"))
            .collect()
    }

    pub fn acks_with(&self, success: bool) -> usize {
        self.acks().iter().filter(|ack| ack.success == success).count()
    }

    pub fn send(&mut self, frame_type: FrameType, payload: Vec<u8>) {
        let encoded = encode_frame(&Frame {
            frame_type: frame_type as u8,
            payload,
            ..Frame::default()
        });
        self.router
            .send_multipart([self.identity.as_slice(), &[], encoded.as_slice()], 0)
            .expect("send to the agent");
    }

    pub fn send_command(&mut self, command: CommandType, args: Vec<u8>) {
        self.send_raw_command(command as u8, args);
    }

    pub fn send_raw_command(&mut self, command_type: u8, args: Vec<u8>) {
        self.commands += 1;
        let command = CommandMessage {
            command_type,
            command_id: format!("cmd-{}", self.commands),
            args,
        };
        self.send(FrameType::Command, pack(&command));
    }

    pub fn send_config(&mut self, interval: i32, heartbeat: i32, process_limit: i32) {
        let update = ConfigUpdate {
            interval_seconds: interval,
            heartbeat_interval_seconds: heartbeat,
            process_limit,
            ..ConfigUpdate::default()
        };
        self.send(FrameType::ConfigUpdate, pack(&update));
    }
}
