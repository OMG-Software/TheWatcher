//! The wire protocol (port of `common/protocol.hpp`).
//!
//! Every ZeroMQ message is one CBOR-encoded [`Frame`]: a definite-length array
//! `[type, agent_id, timestamp_ms, payload, protocol_version]`. `payload` is a
//! CBOR byte string holding the type-specific message, itself CBOR-encoded.
//! The compatibility rules are in docs/architecture.md ("Protocol versioning
//! and compatibility"): decoders accept arrays with at least the elements they
//! know and ignore trailing ones; new fields are only ever appended.

pub mod cbor;

use minicbor::Decoder;

use cbor::{
    Seq, put_array, put_bool, put_bytes, put_int64, put_string, put_uint8, read_bool, read_bytes, read_int64,
    read_string, read_uint8,
};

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
    /// Appends this value's CBOR encoding (see [`cbor`] for the integer widths).
    fn encode(&self, out: &mut Vec<u8>);
    /// Reads one value; extra trailing array elements are skipped.
    fn decode(d: &mut Decoder<'_>) -> Result<Self, ProtoError>;
}

/// Serializes a value to CBOR bytes.
pub fn pack<T: Wire>(value: &T) -> Vec<u8> {
    let mut out = Vec::new();
    value.encode(&mut out);
    out
}

/// Decodes a value from a whole CBOR buffer: rejects an empty buffer, a
/// payload that fails the SEC-03 structural scan ([`cbor::validate_structure`]),
/// trailing bytes, or a shape that does not match `T`.
pub fn unpack<T: Wire>(bytes: &[u8]) -> Result<T, ProtoError> {
    if bytes.is_empty() {
        return Err(ProtoError("Cannot decode empty CBOR buffer".to_string()));
    }
    // SEC-03: refuse hostile nesting and declared lengths before decoding. The
    // scan also guarantees `bytes` is exactly one item.
    cbor::validate_structure(bytes)?;

    let mut d = Decoder::new(bytes);
    let value = T::decode(&mut d)?;
    if d.position() != bytes.len() {
        return Err(ProtoError("Trailing bytes after CBOR payload".to_string()));
    }
    Ok(value)
}

pub fn encode_frame(frame: &Frame) -> Vec<u8> {
    pack(frame)
}

pub fn decode_frame(bytes: &[u8]) -> Result<Frame, ProtoError> {
    unpack(bytes)
}

/// Decoding for the server, which must accept agent strings with invalid
/// UTF-8 (issue #56): a Latin-1 hostname, a mount point in a legacy code page,
/// a log line with binary bytes.
///
/// The C++ server copies such strings byte for byte and then replaces every
/// invalid byte with U+FFFD before the status engine, the store or any JSON
/// sees them. Decoding here does both at once, and reports whether anything was
/// replaced so the caller knows a stored copy of the original payload no
/// longer matches the decoded value. Everything else is exactly as strict as
/// [`super::unpack`]. The agent never uses this: a server sending invalid UTF-8
/// is refused.
pub mod lossy {
    use super::{Frame, ProtoError, Wire, cbor::LossyText};

    /// A decoded value and whether any of its strings held invalid UTF-8.
    #[derive(Debug, Clone, PartialEq)]
    pub struct Decoded<T> {
        pub value: T,
        /// True when at least one invalid byte or NUL was replaced with U+FFFD.
        pub replaced: bool,
    }

    /// [`super::unpack`], replacing invalid UTF-8 and NUL in every string.
    pub fn unpack<T: Wire>(bytes: &[u8]) -> Result<Decoded<T>, ProtoError> {
        let scope = LossyText::begin();
        let value = super::unpack(bytes)?;
        Ok(Decoded {
            value,
            replaced: scope.replaced(),
        })
    }

    /// [`super::decode_frame`], replacing invalid UTF-8 in the agent id.
    pub fn decode_frame(bytes: &[u8]) -> Result<Decoded<Frame>, ProtoError> {
        unpack(bytes)
    }
}

// ── CBOR codecs ──────────────────────────────────────────────────────────────

impl Wire for Frame {
    fn encode(&self, out: &mut Vec<u8>) {
        put_array(out, 5);
        put_uint8(out, self.frame_type);
        put_string(out, &self.agent_id);
        put_int64(out, self.timestamp_ms);
        put_bytes(out, &self.payload);
        put_uint8(out, self.protocol_version);
    }

    /// Decodes an array of at least four elements: type, agent id, timestamp,
    /// payload, then the optional protocol version (absent means a legacy
    /// version-1 peer). Further elements are unknown future fields and are
    /// ignored. A version this build does not understand is an error.
    fn decode(d: &mut Decoder<'_>) -> Result<Self, ProtoError> {
        let mut seq = Seq::open(d, 4, "Invalid Frame CBOR payload")?;
        let frame_type = seq.field(d, read_uint8)?;
        let agent_id = seq.field(d, read_string)?;
        let timestamp_ms = seq.field(d, read_int64)?;
        let payload = seq.field(d, read_bytes)?;
        let protocol_version = seq.optional(d, read_uint8)?.unwrap_or(LEGACY_PROTOCOL_VERSION);
        seq.finish(d)?;
        if !(LEGACY_PROTOCOL_VERSION..=PROTOCOL_VERSION).contains(&protocol_version) {
            return Err(ProtoError("Unsupported protocol version".to_string()));
        }
        Ok(Self {
            frame_type,
            agent_id,
            timestamp_ms,
            payload,
            protocol_version,
        })
    }
}

impl Wire for EnrollRequest {
    fn encode(&self, out: &mut Vec<u8>) {
        put_array(out, 5);
        put_string(out, &self.agent_id);
        put_string(out, &self.hostname);
        put_string(out, &self.platform);
        put_string(out, &self.curve_public_key_z85);
        put_string(out, &self.enrollment_token);
    }

    /// 0.7.x agents send 4 elements (no enrollment token); current agents send
    /// 5. Both are accepted so old agents can still enroll after a server
    /// upgrade: a missing token decodes as empty and so fails the server's
    /// ENROLLMENT_TOKEN comparison when one is configured.
    fn decode(d: &mut Decoder<'_>) -> Result<Self, ProtoError> {
        let mut seq = Seq::open(d, 4, "Invalid EnrollRequest CBOR payload")?;
        let agent_id = seq.field(d, read_string)?;
        let hostname = seq.field(d, read_string)?;
        let platform = seq.field(d, read_string)?;
        let curve_public_key_z85 = seq.field(d, read_string)?;
        let enrollment_token = seq.optional(d, read_string)?.unwrap_or_default();
        seq.finish(d)?;
        Ok(Self {
            agent_id,
            hostname,
            platform,
            curve_public_key_z85,
            enrollment_token,
        })
    }
}

impl Wire for EnrollResponse {
    fn encode(&self, out: &mut Vec<u8>) {
        put_array(out, 4);
        put_bool(out, self.approved);
        put_string(out, &self.message);
        put_string(out, &self.server_public_key_z85);
        put_string(out, &self.server_public_key_fingerprint);
    }

    fn decode(d: &mut Decoder<'_>) -> Result<Self, ProtoError> {
        let mut seq = Seq::open(d, 4, "Invalid EnrollResponse CBOR payload")?;
        let approved = seq.field(d, read_bool)?;
        let message = seq.field(d, read_string)?;
        let server_public_key_z85 = seq.field(d, read_string)?;
        let server_public_key_fingerprint = seq.field(d, read_string)?;
        seq.finish(d)?;
        Ok(Self {
            approved,
            message,
            server_public_key_z85,
            server_public_key_fingerprint,
        })
    }
}

impl Wire for LogMatch {
    fn encode(&self, out: &mut Vec<u8>) {
        put_array(out, 4);
        put_string(out, &self.indicator_name);
        put_string(out, &self.path);
        put_string(out, &self.matched_line);
        put_string(out, &self.severity);
    }

    fn decode(d: &mut Decoder<'_>) -> Result<Self, ProtoError> {
        let mut seq = Seq::open(d, 4, "Invalid LogMatch CBOR payload")?;
        let indicator_name = seq.field(d, read_string)?;
        let path = seq.field(d, read_string)?;
        let matched_line = seq.field(d, read_string)?;
        let severity = seq.field(d, read_string)?;
        seq.finish(d)?;
        Ok(Self {
            indicator_name,
            path,
            matched_line,
            severity,
        })
    }
}
