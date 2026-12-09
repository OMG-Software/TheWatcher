//! The command queue and command admission (`PendingCommand`,
//! `ApiServer::drain_commands`, `agent_reachable`, `admit_command` and
//! `enqueue_simple_command` of `server/api.cpp`).

use std::sync::Arc;

use thewatcher::commands::{CommandMessage, CommandType};

use super::error::ApiError;
use super::{Api, locked, read_hook};
use crate::sodium;

/// A command waiting for the ZeroMQ thread to forward it to an agent.
#[derive(Debug, Clone, PartialEq)]
pub struct PendingCommand {
    pub agent_id: String,
    pub cmd: CommandMessage,
}

/// Decides whether an agent can receive a command right now.
pub type ConnectivityCheck = Arc<dyn Fn(&str) -> bool + Send + Sync>;

impl Api {
    /// Drains pending commands, oldest first.
    pub fn drain_commands(&self) -> Vec<PendingCommand> {
        let mut queue = locked(&self.cmd_queue);
        let drained: Vec<PendingCommand> = queue.drain(..).collect();
        if !drained.is_empty() {
            log::trace!("Drained {} pending API command(s)", drained.len());
        }
        drained
    }

    /// True when a command sent to `agent_id` now can be delivered: the
    /// installed connectivity check, or the persisted `connected` flag.
    pub fn agent_reachable(&self, agent_id: &str) -> Result<bool, ApiError> {
        if let Some(check) = read_hook(&self.connectivity_check) {
            return Ok(check(agent_id));
        }
        Ok(self.store.get_agent(agent_id)?.is_some_and(|agent| agent.connected))
    }

    /// Command admission (#54): call first in every route that queues a
    /// command, before anything is changed or queued. Answers 409 when the
    /// agent cannot receive commands.
    pub fn admit_command(&self, agent_id: &str) -> Result<(), ApiError> {
        if self.agent_reachable(agent_id)? {
            Ok(())
        } else {
            Err(ApiError::conflict("agent is offline; command not queued"))
        }
    }

    /// Queues `cmd` for `agent_id`. The command id must already be set.
    pub fn enqueue_command(&self, agent_id: &str, cmd: CommandMessage) {
        locked(&self.cmd_queue).push_back(PendingCommand {
            agent_id: agent_id.to_string(),
            cmd,
        });
    }

    /// Queues a command without arguments and returns its id: a
    /// cryptographically random 16-hex-char command ID (H-3).
    pub fn enqueue_simple_command(&self, agent_id: &str, command_type: CommandType) -> Result<String, ApiError> {
        let command_id = sodium::random_hex(8)?;
        self.enqueue_command(
            agent_id,
            CommandMessage {
                command_type: command_type as u8,
                command_id: command_id.clone(),
                args: Vec::new(),
            },
        );
        Ok(command_id)
    }

    /// A cryptographically random 16-hex-char command id.
    pub fn random_command_id(&self) -> Result<String, ApiError> {
        Ok(sodium::random_hex(8)?)
    }
}
