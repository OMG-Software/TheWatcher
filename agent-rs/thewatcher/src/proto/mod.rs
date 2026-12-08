//! The wire protocol (port of `common/protocol.hpp`).
//!
//! Every ZeroMQ message is one CBOR-encoded [`Frame`]: a definite-length array
//! `[type, agent_id, timestamp_ms, payload, protocol_version]`. `payload` is a
//! CBOR byte string holding the type-specific message, itself CBOR-encoded.
//! The compatibility rules are in docs/architecture.md ("Protocol versioning
//! and compatibility"): decoders accept arrays with at least the elements they
//! know and ignore trailing ones; new fields are only ever appended.

pub mod cbor;

/// Wire protocol version carried by every frame. 1 is the legacy four-element
/// frame without a version field.
pub const PROTOCOL_VERSION: u8 = 2;
pub const LEGACY_PROTOCOL_VERSION: u8 = 1;

/// Frame types, carried as `Frame::frame_type`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameType {
    Heartbeat = 0x01,
    Metrics = 0x02,
    Command = 0x03,
    CommandAck = 0x04,
    ConfigUpdate = 0x05,
    EnrollRequest = 0x06,
    EnrollResponse = 0x07,
    ConfigRequest = 0x08,
    LogMatch = 0x09,
}

impl FrameType {
    /// The frame type for a wire value, or `None` for one this build does not know.
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            0x01 => Some(Self::Heartbeat),
            0x02 => Some(Self::Metrics),
            0x03 => Some(Self::Command),
            0x04 => Some(Self::CommandAck),
            0x05 => Some(Self::ConfigUpdate),
            0x06 => Some(Self::EnrollRequest),
            0x07 => Some(Self::EnrollResponse),
            0x08 => Some(Self::ConfigRequest),
            0x09 => Some(Self::LogMatch),
            _ => None,
        }
    }
}

/// One ZeroMQ message.
#[derive(Debug, Clone, PartialEq)]
pub struct Frame {
    /// A `FrameType` value.
    pub frame_type: u8,
    pub agent_id: String,
    /// Milliseconds since the Unix epoch.
    pub timestamp_ms: i64,
    /// The type-specific message, CBOR-encoded.
    pub payload: Vec<u8>,
    /// The sender's protocol version; decoded as 1 when absent (legacy peer).
    pub protocol_version: u8,
}

impl Default for Frame {
    fn default() -> Self {
        Self {
            frame_type: 0,
            agent_id: String::new(),
            timestamp_ms: 0,
            payload: Vec::new(),
            protocol_version: PROTOCOL_VERSION,
        }
    }
}

/// Agent to server on the enrollment socket.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct EnrollRequest {
    pub agent_id: String,
    pub hostname: String,
    pub platform: String,
    /// The agent's 40-character Z85 CURVE public key.
    pub curve_public_key_z85: String,
    /// SEC-05 pre-shared enrollment token; empty when unused.
    pub enrollment_token: String,
}

/// Server to agent on the enrollment socket. Untrusted until checked (SEC-08).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct EnrollResponse {
    pub approved: bool,
    pub message: String,
    pub server_public_key_z85: String,
    pub server_public_key_fingerprint: String,
}

/// Agent to server when a tailed log line matches a configured pattern.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct LogMatch {
    /// The user-chosen indicator label.
    pub indicator_name: String,
    /// The file that was tailed.
    pub path: String,
    pub matched_line: String,
    /// "yellow", "amber" or "red".
    pub severity: String,
}

/// Any failure to decode (or, rarely, encode) a wire message. The message
/// follows the C++ `std::runtime_error` texts where one exists.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct ProtoError(pub String);

/// A message with a CBOR wire form.
pub trait Wire: Sized {
    /// Appends this value's CBOR encoding.
    fn encode(&self, e: &mut minicbor::Encoder<&mut Vec<u8>>) -> Result<(), ProtoError>;
    /// Reads one value; extra trailing array elements are skipped.
    fn decode(d: &mut minicbor::Decoder<'_>) -> Result<Self, ProtoError>;
}

/// Serializes a value to CBOR bytes.
pub fn pack<T: Wire>(_value: &T) -> Vec<u8> {
    todo!("proto workstream")
}

/// Decodes a value from a whole CBOR buffer: rejects an empty buffer, a
/// payload that fails the SEC-03 structural scan ([`cbor::validate_structure`]),
/// trailing bytes, or a shape that does not match `T`.
pub fn unpack<T: Wire>(_bytes: &[u8]) -> Result<T, ProtoError> {
    todo!("proto workstream")
}

pub fn encode_frame(_frame: &Frame) -> Vec<u8> {
    todo!("proto workstream: pack(frame)")
}

pub fn decode_frame(_bytes: &[u8]) -> Result<Frame, ProtoError> {
    todo!("proto workstream: unpack(bytes)")
}

// ── CBOR codecs ──────────────────────────────────────────────────────────────
// `impl Wire for ...` for Frame, EnrollRequest, EnrollResponse and LogMatch go here.
