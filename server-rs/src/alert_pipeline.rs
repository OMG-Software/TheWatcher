//! The one path every alert takes (port of `server/alert_pipeline.{hpp,cpp}`).

use std::sync::Arc;

use serde_json::{Value, json};
use thewatcher::text_safety::{sanitize_log_text, truncate_utf8};

use crate::indicators;
use crate::json as nlohmann;
use crate::notification_worker::{Notification, NotificationKind, NotificationWorker};
use crate::runbook::resolve_runbook_url;
use crate::store::{AlertRecord, StatusHistoryRow, Store, StoreResult};
use crate::webhook::{mask_webhook_url, parse_webhook_url};

fn is_alert_severity(status: &str) -> bool {
    matches!(status, "yellow" | "amber" | "red")
}

/// An alert any part of the server wants to raise: a metric transition, an
/// offline agent or a log match.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AlertRequest {
    pub agent_id: String,
    pub indicator: String,
    pub old_status: String,
    /// Must be "yellow", "amber" or "red".
    pub new_status: String,
    pub message: String,
    pub created_at: i64,
    /// Skip the alert when an open (unacknowledged, undeleted) alert with the
    /// same agent, indicator and severity exists. Used by sources that can
    /// repeat without a state change, such as log matches.
    pub deduplicate: bool,
    /// Insert through `Store::insert_heartbeat_alert_if_absent`, so an agent has
    /// at most one live Heartbeat alert even when several server nodes race (#79).
    /// `has_open_alert` followed by an insert is not atomic; this is.
    pub single_open_heartbeat: bool,
}

/// A log match on `indicator` with `severity` ("yellow", "amber" or "red") as a
/// request for the pipeline; the message quotes at most the first 200
/// characters of the matched line. Log matches can repeat without a state
/// change, so the request de-duplicates.
pub fn log_match_request(
    agent_id: &str,
    indicator: &str,
    severity: &str,
    path: &str,
    matched_line: &str,
    now_ms: i64,
) -> AlertRequest {
    AlertRequest {
        agent_id: agent_id.to_string(),
        indicator: indicator.to_string(),
        old_status: "green".to_string(),
        new_status: severity.to_string(),
        message: format!("Log match in {path}: {}", truncate_utf8(matched_line, 200)),
        created_at: now_ms,
        deduplicate: true,
        single_open_heartbeat: false,
    }
}

/// What [`AlertPipeline`] decided before writing anything.
enum Decision {
    /// No alert, for this reason.
    Skip(AlertOutcome),
    /// Store this alert, its runbook attached.
    Raise(Box<AlertRecord>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlertOutcome {
    Raised,
    InvalidSeverity,
    SuppressedMaintenance,
    SuppressedSilence,
    Deduplicated,
}

/// True when a silence rule covers an alert on `indicator`: a rule for the
/// exact name, for its kind ("disk" covers "disk:/") or for '*'. See
/// `indicators`. The pipeline applies it once per alert; nothing else checks
/// silences.
pub fn is_alert_silenced(store: &dyn Store, agent_id: &str, indicator: &str, now_ms: i64) -> StoreResult<bool> {
    for name in indicators::silence_candidates(indicator) {
        if store.is_silenced(agent_id, &name, now_ms)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The JSON body POSTed to the webhook for a new alert. It carries the runbook
/// link attached to the alert and the agent's own markdown runbook (#53).
pub fn build_webhook_payload(store: &dyn Store, alert: &AlertRecord, alert_id: i64) -> StoreResult<Value> {
    let agent = store.get_agent(&alert.agent_id)?;
    Ok(json!({
        "alert_id": alert_id,
        "agent_id": alert.agent_id,
        "indicator": alert.indicator,
        "old_status": alert.old_status,
        "new_status": alert.new_status,
        "message": alert.message,
        "created_at": alert.created_at,
        "runbook_url": alert.runbook_url,
        "runbook_markdown": agent.map(|agent| agent.runbook_markdown).unwrap_or_default(),
    }))
}

/// The single path every alert takes (#52). In order it: validates the
/// severity, skips agents in maintenance, applies silences, optionally
/// de-duplicates, attaches the runbook, stores the alert and queues the
/// webhook. New alert sources call [`raise`](Self::raise); new per-alert
/// behaviour (for example more notification channels) is added here once.
pub struct AlertPipeline {
    store: Arc<dyn Store>,
    /// Optional collaborator that delivers the webhook.
    worker: Option<Arc<NotificationWorker>>,
}

impl AlertPipeline {
    /// Alerts are stored but no webhook is sent.
    pub fn new(store: Arc<dyn Store>) -> Self {
        Self { store, worker: None }
    }

    /// Alerts are stored and the configured webhook is queued on `worker`.
    pub fn with_worker(store: Arc<dyn Store>, worker: Arc<NotificationWorker>) -> Self {
        Self {
            store,
            worker: Some(worker),
        }
    }

    pub fn raise(&self, request: &AlertRequest) -> StoreResult<AlertOutcome> {
        let alert = match self.prepare(request)? {
            Decision::Skip(outcome) => return Ok(outcome),
            Decision::Raise(alert) => *alert,
        };
        let alert_id = if request.single_open_heartbeat {
            self.store.insert_heartbeat_alert_if_absent(&alert)?
        } else {
            self.store.insert_alert(&alert)?
        };
        if alert_id == 0 {
            // Another node won the race; it already stored and announced the alert.
            log::debug!("Heartbeat alert already open agent_id={}", alert.agent_id);
            return Ok(AlertOutcome::Deduplicated);
        }
        Ok(self.announce(&alert, alert_id))
    }

    /// [`raise`](Self::raise) for a status transition, whose history row is
    /// stored with the alert in one transaction (alone when no alert is
    /// raised). Every check runs first and writes nothing, so a failure before
    /// the commit leaves the old status in place and the next evaluation raises
    /// the alert again. A transition never asks for `single_open_heartbeat`.
    pub fn raise_for_transition(
        &self,
        history: &StatusHistoryRow,
        request: &AlertRequest,
    ) -> StoreResult<AlertOutcome> {
        debug_assert!(
            !request.single_open_heartbeat,
            "a status transition is not a Heartbeat alert"
        );
        match self.prepare(request)? {
            Decision::Skip(outcome) => {
                self.store.insert_status_history(history)?;
                Ok(outcome)
            }
            Decision::Raise(alert) => {
                let alert_id = self.store.insert_status_history_with_alert(history, &alert)?;
                Ok(self.announce(&alert, alert_id))
            }
        }
    }

    /// The checks, in order, and the alert to store with its runbook attached.
    /// Reads only.
    fn prepare(&self, request: &AlertRequest) -> StoreResult<Decision> {
        let store = self.store.as_ref();
        if !is_alert_severity(&request.new_status) {
            log::warn!(
                "Alert dropped: invalid severity agent_id={} indicator={} severity={}",
                sanitize_log_text(&request.agent_id),
                sanitize_log_text(&request.indicator),
                sanitize_log_text(&request.new_status)
            );
            return Ok(Decision::Skip(AlertOutcome::InvalidSeverity));
        }

        let agent = store.get_agent(&request.agent_id)?;
        if agent.is_some_and(|agent| agent.maintenance) {
            log::debug!(
                "Alert suppressed by maintenance agent_id={} indicator={}",
                sanitize_log_text(&request.agent_id),
                sanitize_log_text(&request.indicator)
            );
            return Ok(Decision::Skip(AlertOutcome::SuppressedMaintenance));
        }

        if is_alert_silenced(store, &request.agent_id, &request.indicator, request.created_at)? {
            log::debug!(
                "Alert suppressed by silence rule agent_id={} indicator={}",
                sanitize_log_text(&request.agent_id),
                sanitize_log_text(&request.indicator)
            );
            return Ok(Decision::Skip(AlertOutcome::SuppressedSilence));
        }

        if request.deduplicate && store.has_open_alert(&request.agent_id, &request.indicator, &request.new_status)? {
            log::debug!(
                "Alert deduplicated agent_id={} indicator={} severity={}",
                sanitize_log_text(&request.agent_id),
                sanitize_log_text(&request.indicator),
                sanitize_log_text(&request.new_status)
            );
            return Ok(Decision::Skip(AlertOutcome::Deduplicated));
        }

        let mut alert = AlertRecord {
            agent_id: request.agent_id.clone(),
            indicator: request.indicator.clone(),
            old_status: request.old_status.clone(),
            new_status: request.new_status.clone(),
            message: request.message.clone(),
            created_at: request.created_at,
            ..AlertRecord::default()
        };
        // The one runbook resolver: agent before generic, exact indicator before kind before '*', and a
        // stored URL that fails validation is skipped (runbook.rs).
        alert.runbook_url = resolve_runbook_url(store, &alert.agent_id, &alert.indicator, &alert.new_status)?;
        Ok(Decision::Raise(Box::new(alert)))
    }

    /// Logs the stored alert and queues its webhook.
    /// The alert is already committed, so this cannot fail: a store error
    /// while preparing the webhook loses only the webhook, and is logged. Were
    /// it returned, the caller would take a stored alert for a failed one,
    /// stop work it still has to do (the offline check's other agents) and
    /// could raise the alert a second time.
    fn announce(&self, alert: &AlertRecord, alert_id: i64) -> AlertOutcome {
        log::warn!(
            "Generated alert id={} agent_id={} indicator={} old={} new={}",
            alert_id,
            sanitize_log_text(&alert.agent_id),
            sanitize_log_text(&alert.indicator),
            sanitize_log_text(&alert.old_status),
            sanitize_log_text(&alert.new_status)
        );
        if let Err(error) = self.notify(alert, alert_id) {
            log::warn!("Alert webhook not queued alert_id={alert_id}: {error}");
        }
        AlertOutcome::Raised
    }

    /// Queues the alert webhook of the agent's tenant (ADR-0018). The URL is
    /// read and validated here and the payload is built here, so the worker
    /// thread never touches the store. An alert whose agent is gone has no
    /// tenant, so no webhook.
    fn notify(&self, alert: &AlertRecord, alert_id: i64) -> StoreResult<()> {
        let Some(worker) = &self.worker else {
            return Ok(());
        };
        let Some(agent) = self.store.get_agent(&alert.agent_id)? else {
            return Ok(());
        };
        let tenant_id = agent.tenant_id;
        let webhook_url = self
            .store
            .get_tenant_setting(tenant_id, "notifications.webhook_url", "")?;
        if webhook_url.is_empty() {
            return Ok(());
        }

        let Some(target) = parse_webhook_url(&webhook_url) else {
            // The path and query usually hold the endpoint's secret.
            log::warn!(
                "Skipping unsupported webhook URL of tenant {tenant_id}: {}",
                mask_webhook_url(&webhook_url)
            );
            return Ok(());
        };

        let payload = build_webhook_payload(self.store.as_ref(), alert, alert_id)?;

        // A full queue drops the webhook; the worker logs that with the alert
        // id (the notification's tag) and counts it.
        worker.submit(Notification {
            kind: NotificationKind::AlertWebhook,
            tenant_id,
            url: webhook_url,
            target,
            // Strings are always valid UTF-8 here (agent text is decoded
            // lossily, #56), so serialising cannot fail.
            body: nlohmann::dump(&payload),
            tag: alert_id,
            timeout_seconds: 2,
            max_attempts: 3,
        });
        Ok(())
    }
}
