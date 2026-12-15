//! The offline rule and the "agent has gone offline" alert (port of
//! `server/offline_alerts.{hpp,cpp}`).

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use serde_json::Value;
use thewatcher::limits::HEARTBEAT_INTERVAL_RANGE;
use thewatcher::text_safety::sanitize_log_text;

use crate::alert_pipeline::{AlertOutcome, AlertPipeline, AlertRequest};
use crate::indicators;
use crate::json as nlohmann;
use crate::stdlib_parse::stoi;
use crate::store::{Store, StoreResult};

/// Number of heartbeat intervals an agent may stay silent before it counts as
/// offline, however small the configured `offline_after_seconds` is (#46).
pub const OFFLINE_HEARTBEAT_MULTIPLE: i32 = 3;

const SETTING_KEY: &str = "agents.operator_disconnected";

/// The silence allowed before an agent is marked offline:
/// `max(offline_after_seconds, OFFLINE_HEARTBEAT_MULTIPLE * heartbeat_interval)`.
pub fn effective_offline_timeout_seconds(offline_after_seconds: i32, heartbeat_interval_seconds: i32) -> i32 {
    offline_after_seconds.max(OFFLINE_HEARTBEAT_MULTIPLE.saturating_mul(heartbeat_interval_seconds.max(0)))
}

/// The route timeouts of one server tick: the offline base is read from the
/// store once (by [`OfflineAlerts::route_timeouts`]) and applied to every
/// route, so expiring routes costs no store read per route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouteTimeouts {
    /// The saved or configured `offline_after_seconds`; not positive when
    /// offline detection is off.
    base_seconds: i32,
}

impl RouteTimeouts {
    /// How long the route of an agent with this heartbeat interval may go
    /// without a frame before the server drops it: the offline timeout, or,
    /// with offline detection off, [`OFFLINE_HEARTBEAT_MULTIPLE`] heartbeat
    /// intervals. An agent silent for that long cannot be reached, whether or
    /// not its silence raises an alert, so commands for it are refused rather
    /// than sent to a dead route. A non-positive heartbeat counts as the
    /// shortest valid one, with offline detection on or off.
    pub fn seconds_for(&self, heartbeat_interval_seconds: i32) -> i32 {
        effective_offline_timeout_seconds(
            self.base_seconds.max(0),
            heartbeat_interval_seconds.max(HEARTBEAT_INTERVAL_RANGE.min),
        )
    }
}

/// Raises the "agent has gone offline" alert through the [`AlertPipeline`] and
/// remembers agents an operator disconnected on purpose (#156).
///
/// An operator DISCONNECT is a deliberate state, not a failure: such an agent
/// raises no Heartbeat alert, so nothing escalates. The mark is kept in the
/// store (setting `agents.operator_disconnected`) so it survives a restart, and
/// is cleared when the agent next sends a frame, i.e. connects again.
///
/// It also owns the offline rule (#46): an agent is offline once silent for
/// longer than max(base, 3 x its heartbeat interval), where base is the saved
/// "offline_after_seconds" setting, else `default_offline_after_seconds` (the
/// config value). A non-positive base disables offline detection.
pub struct OfflineAlerts {
    store: Arc<dyn Store>,
    pipeline: Arc<AlertPipeline>,
    default_offline_after_seconds: i32,
    operator_disconnected: BTreeSet<String>,
    /// The route timeouts last read from the store; at first, the
    /// configured default.
    last_route_timeouts: RouteTimeouts,
}

impl OfflineAlerts {
    /// Reads the operator-disconnected agents from the store. A store error is
    /// returned, so the server does not start as if no agent had been
    /// disconnected on purpose; a malformed setting is treated as empty (the
    /// worst case is an alert for an agent disconnected before the restart).
    pub fn new(
        store: Arc<dyn Store>,
        pipeline: Arc<AlertPipeline>,
        default_offline_after_seconds: i32,
    ) -> StoreResult<Self> {
        let text = store.get_setting(SETTING_KEY, "[]")?;
        let operator_disconnected = match Self::parse(&text) {
            Ok(ids) => ids,
            Err(message) => {
                log::warn!("Ignoring malformed {SETTING_KEY} setting: {message}");
                BTreeSet::new()
            }
        };
        Ok(Self {
            store,
            pipeline,
            default_offline_after_seconds,
            operator_disconnected,
            last_route_timeouts: RouteTimeouts {
                base_seconds: default_offline_after_seconds,
            },
        })
    }

    /// The ids in the stored setting; the message is the one the C++ logged
    /// for a JSON error.
    fn parse(text: &str) -> Result<BTreeSet<String>, String> {
        let stored = nlohmann::parse(text.as_bytes()).map_err(|error| error.to_string())?;
        // nlohmann iterates an array's elements, an object's values and, for any
        // other value, the value itself (null: nothing).
        let items: Vec<&Value> = match &stored {
            Value::Array(items) => items.iter().collect(),
            Value::Object(map) => map.values().collect(),
            Value::Null => Vec::new(),
            other => vec![other],
        };
        items
            .into_iter()
            .map(|item| nlohmann::get::<String>(item).map_err(|error| error.to_string()))
            .collect()
    }

    /// Records that an operator disconnected `agent_id` on purpose. When the
    /// store refuses, nothing changes and the same call can be made again.
    pub fn mark_operator_disconnect(&mut self, agent_id: &str) -> StoreResult<()> {
        if self.operator_disconnected.contains(agent_id) {
            return Ok(());
        }
        let mut marked = self.operator_disconnected.clone();
        marked.insert(agent_id.to_string());
        self.replace(marked)
    }

    /// The agent sent a frame: it is connected again, so the mark is cleared.
    /// When the store refuses, the mark stays (in memory as in the store) and
    /// the agent's next frame clears it.
    pub fn agent_seen(&mut self, agent_id: &str) -> StoreResult<()> {
        if !self.operator_disconnected.contains(agent_id) {
            return Ok(());
        }
        let mut marked = self.operator_disconnected.clone();
        marked.remove(agent_id);
        self.replace(marked)
    }

    pub fn is_operator_disconnected(&self, agent_id: &str) -> bool {
        self.operator_disconnected.contains(agent_id)
    }

    /// The effective offline timeout for an agent with this heartbeat interval,
    /// or 0 when offline detection is disabled. The saved setting wins over the
    /// configured default in both directions.
    pub fn timeout_seconds_for(&self, heartbeat_interval_seconds: i32) -> StoreResult<i32> {
        let base_seconds = self.base_seconds()?;
        // The saved setting overrides the config in both directions; detection is
        // off only when the resulting base is not positive.
        if base_seconds <= 0 {
            return Ok(0);
        }
        Ok(effective_offline_timeout_seconds(
            base_seconds,
            heartbeat_interval_seconds,
        ))
    }

    /// The route timeouts for one server tick, from one read of the setting.
    /// They are also kept as [`last_route_timeouts`](Self::last_route_timeouts).
    pub fn route_timeouts(&mut self) -> StoreResult<RouteTimeouts> {
        let timeouts = RouteTimeouts {
            base_seconds: self.base_seconds()?,
        };
        self.last_route_timeouts = timeouts;
        Ok(timeouts)
    }

    /// The route timeouts last read by [`route_timeouts`](Self::route_timeouts),
    /// or the configured default before any read has worked. Routes expire
    /// with these when the store cannot be read, so an outage does not keep
    /// a dead agent's route, and with it the API's admission of its
    /// commands, alive.
    pub fn last_route_timeouts(&self) -> RouteTimeouts {
        self.last_route_timeouts
    }

    /// The saved `offline_after_seconds`, else the configured default. Not
    /// positive when offline detection is off.
    fn base_seconds(&self) -> StoreResult<i32> {
        let setting = self.store.get_setting("offline_after_seconds", "")?;
        if setting.is_empty() {
            return Ok(self.default_offline_after_seconds);
        }
        Ok(stoi(&setting).unwrap_or_else(|| {
            log::warn!("Ignoring invalid offline_after_seconds setting '{setting}'");
            self.default_offline_after_seconds
        }))
    }

    pub fn detection_enabled(&self) -> StoreResult<bool> {
        Ok(self.timeout_seconds_for(0)? > 0)
    }

    /// Marks approved, connected agents silent for longer than their timeout as
    /// offline and returns their ids. Agents in maintenance are skipped, and so
    /// are agents of a suspended tenant (ADR-0018): the data plane drops their
    /// frames on purpose, so their silence is no loss, and the resume restarts
    /// their timeout. Does nothing when detection is disabled.
    pub fn mark_silent_agents_offline(&self, now_ms: i64) -> StoreResult<Vec<String>> {
        let mut gone = Vec::new();
        if !self.detection_enabled()? {
            return Ok(gone);
        }

        // One read per tenant, not per agent. A tenant that is gone counts as
        // suspended, as in the data plane.
        let mut suspended: HashMap<i64, bool> = HashMap::new();
        for agent in self.store.list_approved_agents()? {
            if !agent.connected || agent.maintenance || agent.last_seen <= 0 {
                continue;
            }
            let tenant_suspended = match suspended.get(&agent.tenant_id) {
                Some(known) => *known,
                None => {
                    let read = self.store.tenant_suspended(agent.tenant_id)?.unwrap_or(true);
                    suspended.insert(agent.tenant_id, read);
                    read
                }
            };
            if tenant_suspended {
                continue;
            }
            let timeout_s = self.timeout_seconds_for(agent.heartbeat_interval)?;
            if agent.last_seen < now_ms - i64::from(timeout_s) * 1000 {
                self.store.mark_agent_offline(&agent.agent_id)?;
                gone.push(agent.agent_id);
            }
        }
        Ok(gone)
    }

    /// Marks silent agents offline, then raises a Heartbeat alert for each
    /// approved, disconnected agent that has none open, except
    /// operator-disconnected ones and those of a suspended tenant. Returns the number raised. Does nothing when
    /// offline detection is disabled.
    pub fn raise_for_offline_agents(&self, now_ms: i64) -> StoreResult<i32> {
        if !self.detection_enabled()? {
            return Ok(0);
        }
        self.mark_silent_agents_offline(now_ms)?;

        let mut raised = 0;
        for agent_id in self.store.get_offline_unalerted_agent_ids()? {
            if self.is_operator_disconnected(&agent_id) {
                continue;
            }
            let outcome = self.pipeline.raise(&AlertRequest {
                agent_id: agent_id.clone(),
                indicator: indicators::HEARTBEAT.to_string(),
                old_status: "green".to_string(),
                new_status: "red".to_string(),
                message: "Agent has gone offline (no heartbeat received)".to_string(),
                created_at: now_ms,
                deduplicate: false,
                single_open_heartbeat: true,
            })?;
            if outcome == AlertOutcome::Raised {
                raised += 1;
                log::info!("Created dead-agent alert for agent_id={}", sanitize_log_text(&agent_id));
            }
        }
        Ok(raised)
    }

    /// Saves `marked` and only then makes it the set in memory, so memory
    /// never holds a mark the store does not (or the other way round).
    fn replace(&mut self, marked: BTreeSet<String>) -> StoreResult<()> {
        let ids: Vec<&String> = marked.iter().collect();
        self.store
            .set_setting(SETTING_KEY, &serde_json::json!(ids).to_string())?;
        self.operator_disconnected = marked;
        Ok(())
    }
}
