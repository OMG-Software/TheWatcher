//! The command queue and command admission (`PendingCommand`,
//! `ApiServer::drain_commands`, `agent_reachable`, `admit_command` and
//! `enqueue_simple_command` of `server/api.cpp`).

use std::sync::Arc;
use std::sync::atomic::Ordering;

use thewatcher::commands::{CommandMessage, CommandType};

use super::error::ApiError;
use super::{Api, locked, read_hook};
use crate::sodium;

/// A command waiting for the ZeroMQ thread to forward it to an agent.
#[derive(Debug, Clone, PartialEq)]
pub struct PendingCommand {
    pub agent_id: String,
    pub cmd: CommandMessage,
    /// How many suspensions the server had made when the command was queued
    /// (see [`Api::suspended_since`]).
    pub queued_after_suspensions: u64,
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

    /// True when a command sent to `agent_id` now can be delivered: its
    /// tenant is not suspended, and the installed connectivity check, or the
    /// persisted `connected` flag, says the server holds a connection to it.
    pub fn agent_reachable(&self, agent_id: &str) -> Result<bool, ApiError> {
        Ok(!self.agent_tenant_suspended(agent_id)? && self.agent_connected(agent_id)?)
    }

    /// Whether the server holds a connection to `agent_id`.
    fn agent_connected(&self, agent_id: &str) -> Result<bool, ApiError> {
        if let Some(check) = read_hook(&self.connectivity_check) {
            return Ok(check(agent_id));
        }
        Ok(self.store.get_agent(agent_id)?.is_some_and(|agent| agent.connected))
    }

    /// Whether `agent_id`'s tenant is suspended (ADR-0018), a tenant that is
    /// gone counting as suspended. The server cuts such an agent off, though it
    /// may still hold its connection until the agent's next frame. False for an
    /// agent that is not stored.
    fn agent_tenant_suspended(&self, agent_id: &str) -> Result<bool, ApiError> {
        Ok(match self.store.get_agent(agent_id)? {
            Some(agent) => self.store.tenant_suspended(agent.tenant_id)?.unwrap_or(true),
            None => false,
        })
    }

    /// Command admission (#54): call first in every route that queues a
    /// command, before anything is changed or queued. Answers 409 when the
    /// agent cannot receive commands: it is not connected, or its tenant is
    /// suspended.
    pub fn admit_command(&self, agent_id: &str) -> Result<(), ApiError> {
        if self.agent_tenant_suspended(agent_id)? {
            Err(ApiError::conflict(
                "the agent's tenant is suspended; command not queued",
            ))
        } else if self.agent_connected(agent_id)? {
            Ok(())
        } else {
            Err(ApiError::conflict("agent is offline; command not queued"))
        }
    }

    /// Refuses a change for an agent of a suspended tenant with 409, as
    /// [`Api::admit_command`] does, whether or not the agent is connected.
    pub fn refuse_suspended_agent(&self, agent_id: &str) -> Result<(), ApiError> {
        if self.agent_tenant_suspended(agent_id)? {
            Err(ApiError::conflict(
                "the agent's tenant is suspended; command not queued",
            ))
        } else {
            Ok(())
        }
    }

    /// Owes `agent_id` a RESUME: its maintenance ended on the server's side
    /// (an operator's Resume, or timed or scheduled maintenance that ran
    /// out) and it may still be paused, since an agent keeps its paused state
    /// across a lost connection. Queued now if the agent is reachable. The
    /// data plane sends it again while it is owed (see [`Api::resume_owed`])
    /// until the agent acknowledges one queued for this debt; an ACK of a
    /// RESUME from an earlier debt settles nothing. A new debt replaces an
    /// old one. Held in memory only: after a server restart nothing is owed.
    ///
    /// The caller holds the change lock, as the Resume route does, so no
    /// PAUSE can be queued between the end of maintenance and this RESUME.
    /// The server loop uses [`Api::owe_resume_from_loop`] instead.
    pub fn owe_resume(&self, agent_id: &str) -> Result<(), ApiError> {
        locked(&self.owed_resumes).insert(agent_id.to_string(), Default::default());
        if self.agent_reachable(agent_id)? {
            let command_id = self.enqueue_simple_command(agent_id, CommandType::Resume)?;
            self.count_owed_resume(agent_id, &command_id);
            log::debug!(
                "Queued RESUME id={command_id} agent={}",
                thewatcher::text_safety::sanitize_log_text(agent_id)
            );
        }
        Ok(())
    }

    /// [`Api::owe_resume`] for the server loop, which ended the maintenance
    /// outside the change lock and must not wait for it: the RESUME is owed,
    /// and queued now only through [`Api::try_queue_owed_resume`].
    pub fn owe_resume_from_loop(&self, agent_id: &str) -> Result<(), ApiError> {
        locked(&self.owed_resumes).insert(agent_id.to_string(), Default::default());
        if self.agent_reachable(agent_id)?
            && let Some(command_id) = self.try_queue_owed_resume(agent_id)?
        {
            log::debug!(
                "Queued RESUME id={command_id} agent={}",
                thewatcher::text_safety::sanitize_log_text(agent_id)
            );
        }
        Ok(())
    }

    /// Queues the RESUME `agent_id` is owed, under the change lock, so it
    /// cannot follow a PAUSE an operator queued after the maintenance ended:
    /// the agent's stored maintenance is read again there, and an agent in
    /// maintenance again (or gone) is owed nothing. `None` when nothing was
    /// queued, including when the lock is busy with an API change (the debt
    /// stays, and the data plane tries again on the agent's next frame) and
    /// when a RESUME for the agent is still waiting to be dispatched after
    /// any PAUSE there: that one counts for the debt instead.
    pub fn try_queue_owed_resume(&self, agent_id: &str) -> Result<Option<String>, ApiError> {
        let Some(_change_guard) = self.try_change_lock() else {
            return Ok(None);
        };
        if !self.resume_owed(agent_id) {
            return Ok(None);
        }
        let in_maintenance = self.store().get_agent(agent_id)?.is_none_or(|agent| agent.maintenance);
        if in_maintenance {
            self.settle_resume(agent_id);
            return Ok(None);
        }
        // The last PAUSE or RESUME waiting for this agent, if it is a RESUME,
        // already does what is owed. A RESUME before a PAUSE does not.
        let waiting = locked(&self.cmd_queue)
            .iter()
            .rev()
            .find(|pending| {
                pending.agent_id == agent_id
                    && (pending.cmd.command_type == CommandType::Resume as u8
                        || pending.cmd.command_type == CommandType::Pause as u8)
            })
            .filter(|pending| pending.cmd.command_type == CommandType::Resume as u8)
            .map(|pending| pending.cmd.command_id.clone());
        if let Some(command_id) = waiting {
            self.count_owed_resume(agent_id, &command_id);
            return Ok(None);
        }
        let command_id = self.enqueue_simple_command(agent_id, CommandType::Resume)?;
        self.count_owed_resume(agent_id, &command_id);
        Ok(Some(command_id))
    }

    /// Counts `command_id` as a RESUME queued for `agent_id`'s current debt.
    fn count_owed_resume(&self, agent_id: &str, command_id: &str) {
        if let Some(queued) = locked(&self.owed_resumes).get_mut(agent_id) {
            queued.insert(command_id.to_string());
        }
    }

    /// Whether `agent_id` is owed a RESUME (see [`Api::owe_resume`]).
    pub fn resume_owed(&self, agent_id: &str) -> bool {
        locked(&self.owed_resumes).contains_key(agent_id)
    }

    /// Settles `agent_id`'s owed RESUME whatever was queued for it: it is in
    /// maintenance again, or deleted. Returns whether one was owed.
    pub fn settle_resume(&self, agent_id: &str) -> bool {
        locked(&self.owed_resumes).remove(agent_id).is_some()
    }

    /// Settles `agent_id`'s owed RESUME if `command_id`, which the agent
    /// acknowledged, was queued for it. Returns whether it settled the debt.
    pub fn settle_resume_ack(&self, agent_id: &str, command_id: &str) -> bool {
        let mut owed = locked(&self.owed_resumes);
        if owed.get(agent_id).is_some_and(|queued| queued.contains(command_id)) {
            owed.remove(agent_id);
            return true;
        }
        false
    }

    /// Counts a suspension of `tenant_id`. Called under the exclusive
    /// suspension gate, with the flag stored.
    pub(crate) fn count_suspension(&self, tenant_id: i64) {
        let count = self.suspensions.fetch_add(1, Ordering::SeqCst) + 1;
        locked(&self.last_suspension).insert(tenant_id, count);
    }

    /// Whether `tenant_id` was suspended after a command was queued with
    /// `queued_after_suspensions`, though it may be resumed already: such a
    /// command was admitted for the tenant as it was before the suspension,
    /// and is never sent.
    pub fn suspended_since(&self, tenant_id: i64, queued_after_suspensions: u64) -> bool {
        locked(&self.last_suspension)
            .get(&tenant_id)
            .is_some_and(|count| *count > queued_after_suspensions)
    }

    /// Takes the queued commands for any of `agent_ids` out of the queue
    /// without sending them, and returns how many there were.
    pub(crate) fn drop_queued_commands(&self, agent_ids: &std::collections::HashSet<&str>) -> usize {
        let mut queue = locked(&self.cmd_queue);
        let before = queue.len();
        queue.retain(|pending| !agent_ids.contains(pending.agent_id.as_str()));
        before - queue.len()
    }

    /// Queues `cmd` for `agent_id`. The command id must already be set.
    pub fn enqueue_command(&self, agent_id: &str, cmd: CommandMessage) {
        locked(&self.cmd_queue).push_back(PendingCommand {
            agent_id: agent_id.to_string(),
            cmd,
            queued_after_suspensions: self.suspensions.load(Ordering::SeqCst),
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
