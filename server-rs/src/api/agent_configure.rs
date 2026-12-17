//! `POST /api/agents/:id/thresholds` and `POST /api/agents/:id/collector_config`
//! (the Configure modal's save; port of those routes in `server/api.cpp`).

use serde_json::json;
use thewatcher::collector_config::CollectorConfig;

use crate::access::Level;
use crate::json::{self, ToJson};
use crate::store::AgentConfigUpdate;
use crate::validation::{self, limits};

use super::Api;
use super::agent_config::{agent_config_revision, apply_threshold_payload, validate_collector_config};
use super::error::{ApiError, HandlerResult};
use super::helpers::{json_int_in_range, parse_json_body};
use super::request::Request;
use super::response::Response;
use super::router::Routes;

pub(super) fn register(routes: &mut Routes) {
    routes.post("/api/agents/:id/thresholds", set_thresholds);
    routes.post("/api/agents/:id/collector_config", save_collector_config);
}

fn ok(res: &mut Response) -> HandlerResult {
    res.set_json(&json!({ "ok": true }));
    Ok(())
}

fn set_thresholds(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    let id = req.path_param("id");
    api.require_agent_access(req, Level::Operator, id)?;

    // Like the Configure save: access is checked again under the change lock,
    // so nothing is written for a caller whose access was revoked while it
    // waited, and two changes are applied one after the other.
    let (_change_guard, _session) =
        api.change_lock_authorized(|| api.require_agent_access(req, Level::Operator, id))?;
    let Some(record) = api.store().get_agent(id)? else {
        return Err(ApiError::not_found("agent not found"));
    };

    let body = parse_json_body(req)?;
    let updated = apply_threshold_payload(record, &body)?;
    api.store().set_agent_thresholds(&updated)?;
    log::info!("Updated per-agent thresholds id={id}");
    ok(res)
}

fn save_collector_config(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    let id = req.path_param("id");
    api.require_agent_access(req, Level::Operator, id)?;

    // Held from the revision check to the write, so two saves that carry
    // the same revision cannot both pass the check (issue #112), and no
    // interval, process limit or runbook write lands in between. Access is
    // checked again under it, on the groups as they are now.
    let (_change_guard, session) = api.change_lock_authorized(|| api.require_agent_access(req, Level::Operator, id))?;
    let Some(record) = api.store().get_agent(id)? else {
        return Err(ApiError::not_found("agent not found"));
    };

    let body = parse_json_body(req)?;
    let interval = json_int_in_range(
        json::at(&body, "collection_interval")?,
        "collection_interval",
        i64::from(limits::MIN_INTERVAL_SECONDS),
        i64::from(limits::MAX_INTERVAL_SECONDS),
    )?;
    let heartbeat_interval = if json::contains(&body, "heartbeat_interval") {
        json_int_in_range(
            json::at(&body, "heartbeat_interval")?,
            "heartbeat_interval",
            i64::from(limits::MIN_HEARTBEAT_SECONDS),
            i64::from(limits::MAX_HEARTBEAT_SECONDS),
        )?
    } else {
        record.heartbeat_interval
    };
    validation::require_valid(validation::check_range(
        "heartbeat_interval",
        i64::from(heartbeat_interval),
        i64::from(limits::MIN_HEARTBEAT_SECONDS),
        i64::from(limits::MAX_HEARTBEAT_SECONDS),
    ))?;
    let process_limit = json_int_in_range(
        json::at(&body, "process_limit")?,
        "process_limit",
        i64::from(limits::MIN_PROCESS_LIMIT),
        i64::from(limits::MAX_PROCESS_LIMIT),
    )?;

    let config: CollectorConfig = json::get_at(&body, "collector_config")?;
    validate_collector_config(&config, &record.collector_config.logs)?;

    // SEC-10: a log path makes the agent read a local file and put
    // its contents on the dashboard — only the tenant's admins may set
    // them. Operators keep full access to every other collector
    // setting, and may resubmit the stored log monitors unchanged
    // (the endpoint replaces the whole config); any difference
    // (added, edited, or removed monitors) needs an admin.
    if session.level != Level::Admin && config.logs.to_json() != record.collector_config.logs.to_json() {
        log::warn!(
            "Non-admin attempted to configure log monitor paths user={} level={}",
            session.login,
            session.level.name()
        );
        return Err(ApiError::forbidden(
            "log monitor paths can only be configured by an admin",
        ));
    }

    // Issue #112: refuse a save made from a stale snapshot. A request
    // without config_revision is applied unconditionally.
    if json::contains(&body, "config_revision") {
        let sent: String = json::get_at(&body, "config_revision")?;
        if sent != agent_config_revision(&record)? {
            return Err(ApiError::conflict(
                "this agent's configuration was changed by someone else; reload it and apply your edits again",
            ));
        }
    }

    let mut update = AgentConfigUpdate {
        collection_interval: interval,
        heartbeat_interval,
        process_limit,
        collector_config: config.clone(),
        runbook_markdown: None,
    };
    if json::contains(&body, "runbook_markdown") {
        // Issue #147: reject, as POST /api/agents/:id/runbook does; a
        // byte cut could split a UTF-8 character and break every list
        // that embeds the runbook.
        let markdown: String = json::get_at(&body, "runbook_markdown")?;
        validation::require_valid(validation::check_text(
            "runbook_markdown",
            &markdown,
            limits::MARKDOWN_BYTES,
            false,
        ))?;
        update.runbook_markdown = Some(markdown);
    }
    api.change_window("configure_agent", id);
    // One statement: the intervals, config and runbook are saved together
    // or not at all (#72).
    if !api.store().save_agent_configuration(id, &update)? {
        return Err(ApiError::not_found("agent not found"));
    }
    log::info!(
        "Updated collector config id={id} interval={interval} heartbeat_interval={heartbeat_interval} \
         process_limit={process_limit} disk_configs={} network_configs={} process_watches={}",
        config.disks.len(),
        config.networks.len(),
        config.processes.len()
    );
    ok(res)
}
