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
// `impl crate::proto::Wire for ...` for every type above goes here.
