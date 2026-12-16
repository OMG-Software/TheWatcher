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

/// The tenant setting that holds a tenant's offline base (ADR-0018).
const OFFLINE_SETTING_KEY: &str = "offline_after_seconds";

/// The silence allowed before an agent is marked offline:
/// `max(offline_after_seconds, OFFLINE_HEARTBEAT_MULTIPLE * heartbeat_interval)`.
pub fn effective_offline_timeout_seconds(offline_after_seconds: i32, heartbeat_interval_seconds: i32) -> i32 {
    offline_after_seconds.max(OFFLINE_HEARTBEAT_MULTIPLE.saturating_mul(heartbeat_interval_seconds.max(0)))
}

/// The offline bases of one server tick, one per tenant (ADR-0018): read
/// from the store once (by [`OfflineAlerts::route_timeouts`]) and applied to
/// every route and agent, so a scan costs no store read per agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteTimeouts {
    /// The configured `offline_after_seconds`, for a tenant that saved none.
    default_seconds: i32,
    /// Each tenant's saved `offline_after_seconds`; not positive when the
    /// tenant has offline detection off.
    tenants: HashMap<i64, i32>,
}

impl RouteTimeouts {
    /// Every tenant on the configured default.
    pub fn with_default(default_seconds: i32) -> Self {
        Self {
            default_seconds,
            tenants: HashMap::new(),
        }
    }

    /// The tenant's `offline_after_seconds`: its own when saved, else the
    /// configured default. Not positive when its offline detection is off.
    pub fn base_seconds(&self, tenant_id: i64) -> i32 {
        self.tenants.get(&tenant_id).copied().unwrap_or(self.default_seconds)
    }

    /// The silence after which an agent of the tenant with this heartbeat
    /// interval counts as offline, or 0 when the tenant's detection is off.
    pub fn offline_seconds_for(&self, tenant_id: i64, heartbeat_interval_seconds: i32) -> i32 {
        let base = self.base_seconds(tenant_id);
        if base <= 0 {
            return 0;
        }
        effective_offline_timeout_seconds(base, heartbeat_interval_seconds)
    }

    /// How long the route of an agent of the tenant with this heartbeat
    /// interval may go without a frame before the server drops it: the
    /// offline timeout, or, with the tenant's offline detection off,
    /// [`OFFLINE_HEARTBEAT_MULTIPLE`] heartbeat intervals. An agent silent
    /// for that long cannot be reached, whether or not its silence raises an
    /// alert, so commands for it are refused rather than sent to a dead
    /// route. A non-positive heartbeat counts as the shortest valid one, with
    /// offline detection on or off.
    pub fn seconds_for(&self, tenant_id: i64, heartbeat_interval_seconds: i32) -> i32 {
        effective_offline_timeout_seconds(
            self.base_seconds(tenant_id).max(0),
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
/// longer than max(base, 3 x its heartbeat interval), where base is its
/// tenant's saved "offline_after_seconds" setting (ADR-0018), else
/// `default_offline_after_seconds` (the config value). A non-positive base
/// disables offline detection for that tenant.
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
            last_route_timeouts: RouteTimeouts::with_default(default_offline_after_seconds),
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

    /// The effective offline timeout for an agent of the tenant with this
    /// heartbeat interval, or 0 when the tenant has offline detection off. The
    /// tenant's saved setting wins over the configured default in both
    /// directions.
    pub fn timeout_seconds_for(&self, tenant_id: i64, heartbeat_interval_seconds: i32) -> StoreResult<i32> {
        let setting = self.store.get_tenant_setting(tenant_id, OFFLINE_SETTING_KEY, "")?;
        let base_seconds = self.parse_base(tenant_id, &setting);
        if base_seconds <= 0 {
            return Ok(0);
        }
        Ok(effective_offline_timeout_seconds(
            base_seconds,
            heartbeat_interval_seconds,
        ))
    }

    /// Whether the tenant has offline detection on.
    pub fn detection_enabled(&self, tenant_id: i64) -> StoreResult<bool> {
        Ok(self.timeout_seconds_for(tenant_id, 0)? > 0)
    }

    /// The offline bases of every tenant for one server tick, from one read of
    /// the setting. They are also kept as
    /// [`last_route_timeouts`](Self::last_route_timeouts).
    pub fn route_timeouts(&mut self) -> StoreResult<RouteTimeouts> {
        let timeouts = self.read_timeouts()?;
        self.last_route_timeouts = timeouts.clone();
        Ok(timeouts)
    }

    /// The route timeouts last read by [`route_timeouts`](Self::route_timeouts),
    /// or the configured default before any read has worked. Routes expire
    /// with these when the store cannot be read, so an outage does not keep
    /// a dead agent's route, and with it the API's admission of its
    /// commands, alive.
    pub fn last_route_timeouts(&self) -> &RouteTimeouts {
        &self.last_route_timeouts
    }

    fn read_timeouts(&self) -> StoreResult<RouteTimeouts> {
        let tenants = self
            .store
            .list_tenant_setting(OFFLINE_SETTING_KEY)?
            .into_iter()
            .map(|(tenant_id, setting)| (tenant_id, self.parse_base(tenant_id, &setting)))
            .collect();
        Ok(RouteTimeouts {
            default_seconds: self.default_offline_after_seconds,
            tenants,
        })
    }

    /// A tenant's saved `offline_after_seconds`, else the configured default.
    fn parse_base(&self, tenant_id: i64, setting: &str) -> i32 {
        if setting.is_empty() {
            return self.default_offline_after_seconds;
        }
        stoi(setting).unwrap_or_else(|| {
            log::warn!("Ignoring invalid offline_after_seconds setting '{setting}' of tenant {tenant_id}");
            self.default_offline_after_seconds
        })
    }

    /// Marks approved, connected agents silent for longer than their timeout as
    /// offline and returns their ids. Agents in maintenance are skipped, and so
    /// are agents of a suspended tenant (ADR-0018): the data plane drops their
    /// frames on purpose, so their silence is no loss, and the resume restarts
    /// their timeout. An agent whose tenant has offline detection off is
    /// skipped too.
    pub fn mark_silent_agents_offline(&self, now_ms: i64) -> StoreResult<Vec<String>> {
        let timeouts = self.read_timeouts()?;
        self.mark_silent_with(&timeouts, now_ms)
    }

    fn mark_silent_with(&self, timeouts: &RouteTimeouts, now_ms: i64) -> StoreResult<Vec<String>> {
        let mut gone = Vec::new();
        // One read per tenant, not per agent. A tenant that is gone counts as
        // suspended, as in the data plane.
        let mut suspended: HashMap<i64, bool> = HashMap::new();
        for agent in self.store.list_approved_agents()? {
            if !agent.connected || agent.maintenance || agent.last_seen <= 0 {
                continue;
            }
            let timeout_s = timeouts.offline_seconds_for(agent.tenant_id, agent.heartbeat_interval);
            if timeout_s <= 0 {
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
            if agent.last_seen < now_ms - i64::from(timeout_s) * 1000 {
                self.store.mark_agent_offline(&agent.agent_id)?;
                gone.push(agent.agent_id);
            }
        }
        Ok(gone)
    }

    /// Marks silent agents offline, then raises a Heartbeat alert for each
    /// approved, disconnected agent that has none open, except
    /// operator-disconnected ones, those of a suspended tenant and those whose
    /// tenant has offline detection off. Returns the number raised.
    pub fn raise_for_offline_agents(&self, now_ms: i64) -> StoreResult<i32> {
        let timeouts = self.read_timeouts()?;
        self.mark_silent_with(&timeouts, now_ms)?;

        let mut raised = 0;
        for agent_id in self.store.get_offline_unalerted_agent_ids()? {
            if self.is_operator_disconnected(&agent_id) {
                continue;
            }
            let Some(agent) = self.store.get_agent(&agent_id)? else {
                continue;
            };
            if timeouts.base_seconds(agent.tenant_id) <= 0 {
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
