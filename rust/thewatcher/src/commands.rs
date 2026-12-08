//! Server commands, their acknowledgements and the runtime config update
//! (port of the types in `common/commands.hpp`). Field order is wire order.

use crate::collector_config::CollectorConfig;

/// Operator commands, carried as `CommandMessage::command_type`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CommandType {
    /// Change the collection interval (args: `SetIntervalArgs`).
    SetInterval = 0x01,
    /// Change the top-N process count (args: `SetProcessLimitArgs`).
    SetProcessLimit = 0x02,
    RestartCollectors = 0x03,
    /// Pause metric collection; heartbeats and config requests continue.
    Pause = 0x04,
    Resume = 0x05,
    /// Collect and send a metrics report now.
    GetStatus = 0x06,
    /// Acknowledge, then stop the agent and exit the process.
    Disconnect = 0x07,
}

impl CommandType {
    /// The command for a wire value, or `None` for a value this build does not know.
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            0x01 => Some(Self::SetInterval),
            0x02 => Some(Self::SetProcessLimit),
            0x03 => Some(Self::RestartCollectors),
            0x04 => Some(Self::Pause),
            0x05 => Some(Self::Resume),
            0x06 => Some(Self::GetStatus),
            0x07 => Some(Self::Disconnect),
            _ => None,
        }
    }
}

/// Server to agent, inside a `COMMAND` frame's payload.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct CommandMessage {
    /// A `CommandType` value; unknown values must be acked with success = false.
    pub command_type: u8,
    /// Echoed in the `AckMessage`.
    pub command_id: String,
    /// Command-specific CBOR payload (empty for commands without arguments).
    pub args: Vec<u8>,
}

/// Agent to server, inside a `COMMAND_ACK` frame's payload.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct AckMessage {
    pub command_id: String,
    pub success: bool,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SetIntervalArgs {
    pub interval_seconds: i32,
}

impl Default for SetIntervalArgs {
    fn default() -> Self {
        Self { interval_seconds: 30 }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct SetProcessLimitArgs {
    pub limit: i32,
}

impl Default for SetProcessLimitArgs {
    fn default() -> Self {
        Self { limit: 25 }
    }
}

/// Server to agent, inside a `CONFIG_UPDATE` frame's payload: the agent's
/// current runtime settings as saved in the dashboard.
#[derive(Debug, Clone, PartialEq)]
pub struct ConfigUpdate {
    pub interval_seconds: i32,
    pub process_limit: i32,
    pub collector_config: CollectorConfig,
    pub heartbeat_interval_seconds: i32,
}

impl Default for ConfigUpdate {
    fn default() -> Self {
        Self {
            interval_seconds: 30,
            process_limit: 25,
            collector_config: CollectorConfig::default(),
            heartbeat_interval_seconds: 5,
        }
    }
}

// ── CBOR codecs ──────────────────────────────────────────────────────────────

use minicbor::Decoder;

use crate::proto::cbor::{
    Seq, put_array, put_bool, put_bytes, put_int, put_string, put_uint8, read_bool, read_bytes, read_int_narrowed,
    read_string, read_uint8,
};
use crate::proto::{ProtoError, Wire};

// Integers here are read with `read_int_narrowed`: a wire int64 outside the
// `int` range is an error rather than a silent wrap (2^32 + 5 must not become 5).

impl Wire for CommandMessage {
    fn encode(&self, out: &mut Vec<u8>) {
        put_array(out, 3);
        put_uint8(out, self.command_type);
        put_string(out, &self.command_id);
        put_bytes(out, &self.args);
    }

    fn decode(d: &mut Decoder<'_>) -> Result<Self, ProtoError> {
        let mut seq = Seq::open(d, 3, "Invalid CommandMessage CBOR payload")?;
        let command_type = seq.field(d, read_uint8)?;
        let command_id = seq.field(d, read_string)?;
        let args = seq.field(d, read_bytes)?;
        seq.finish(d)?;
        Ok(Self {
            command_type,
            command_id,
            args,
        })
    }
}

impl Wire for AckMessage {
    fn encode(&self, out: &mut Vec<u8>) {
        put_array(out, 3);
        put_string(out, &self.command_id);
        put_bool(out, self.success);
        put_string(out, &self.message);
    }

    fn decode(d: &mut Decoder<'_>) -> Result<Self, ProtoError> {
        let mut seq = Seq::open(d, 3, "Invalid AckMessage CBOR payload")?;
        let command_id = seq.field(d, read_string)?;
        let success = seq.field(d, read_bool)?;
        let message = seq.field(d, read_string)?;
        seq.finish(d)?;
        Ok(Self {
            command_id,
            success,
            message,
        })
    }
}

impl Wire for SetIntervalArgs {
    fn encode(&self, out: &mut Vec<u8>) {
        put_array(out, 1);
        put_int(out, self.interval_seconds);
    }

    fn decode(d: &mut Decoder<'_>) -> Result<Self, ProtoError> {
        let mut seq = Seq::open(d, 1, "Invalid SetIntervalArgs CBOR payload")?;
        let interval_seconds = seq.field(d, read_int_narrowed)?;
        seq.finish(d)?;
        Ok(Self { interval_seconds })
    }
}

impl Wire for SetProcessLimitArgs {
    fn encode(&self, out: &mut Vec<u8>) {
        put_array(out, 1);
        put_int(out, self.limit);
    }

    fn decode(d: &mut Decoder<'_>) -> Result<Self, ProtoError> {
        let mut seq = Seq::open(d, 1, "Invalid SetProcessLimitArgs CBOR payload")?;
        let limit = seq.field(d, read_int_narrowed)?;
        seq.finish(d)?;
        Ok(Self { limit })
    }
}

impl Wire for ConfigUpdate {
    fn encode(&self, out: &mut Vec<u8>) {
        put_array(out, 4);
        put_int(out, self.interval_seconds);
        put_int(out, self.process_limit);
        self.collector_config.encode(out);
        put_int(out, self.heartbeat_interval_seconds);
    }

    /// The heartbeat interval is element 4; older servers send three elements
    /// and the default (5 seconds) applies.
    fn decode(d: &mut Decoder<'_>) -> Result<Self, ProtoError> {
        let mut seq = Seq::open(d, 3, "Invalid ConfigUpdate CBOR payload")?;
        let interval_seconds = seq.field(d, read_int_narrowed)?;
        let process_limit = seq.field(d, read_int_narrowed)?;
        let collector_config = seq.field(d, CollectorConfig::decode)?;
        let heartbeat_interval_seconds = seq
            .optional(d, read_int_narrowed)?
            .unwrap_or(Self::default().heartbeat_interval_seconds);
        seq.finish(d)?;
        Ok(Self {
            interval_seconds,
            process_limit,
            collector_config,
            heartbeat_interval_seconds,
        })
    }
}
