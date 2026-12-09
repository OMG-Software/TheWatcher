//! `POST /api/agents/:id/thresholds` and `POST /api/agents/:id/collector_config`
//! (the Configure modal's save; port of those routes in `server/api.cpp`).

use serde_json::json;
use thewatcher::collector_config::CollectorConfig;

use crate::json::{self, ToJson};
use crate::store::AgentConfigUpdate;
use crate::validation::{self, limits};

use super::Api;
use super::agent_config::{agent_config_revision, apply_threshold_payload, validate_collector_config};
use super::auth::is_global_role;
use super::error::{ApiError, HandlerResult};
use super::helpers::{json_int_in_range, parse_group_ids, parse_json_body};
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
    api.require_agent_access(req, "operator", id)?;

    // Like the Configure save: access is checked again under the change lock,
    // so nothing is written for a caller whose access was revoked while it
    // waited, and two changes are applied one after the other.
    let (_change_guard, _session) = api.change_lock_authorized(|| api.require_agent_access(req, "operator", id))?;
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
    api.require_agent_access(req, "operator", id)?;

    // Held from the revision check to the write, so two saves that carry
    // the same revision cannot both pass the check (issue #112), and no
    // interval, process limit, group or runbook write lands in between.
    // Access is checked again under it, on the groups as they are now.
    let (_change_guard, session) = api.change_lock_authorized(|| api.require_agent_access(req, "operator", id))?;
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
    validate_collector_config(&config)?;

    // SEC-10: a log path makes the agent read a local file and put
    // its contents on the dashboard — only global admins may set
    // them. Operators keep full access to every other collector
    // setting, and may resubmit the stored log monitors unchanged
    // (the endpoint replaces the whole config); any difference
    // (added, edited, or removed monitors) needs a global admin.
    if session.role != "global_admin" && config.logs.to_json() != record.collector_config.logs.to_json() {
        log::warn!(
            "Non-admin attempted to configure log monitor paths user={} role={}",
            session.username,
            session.role
        );
        return Err(ApiError::forbidden(
            "log monitor paths can only be configured by a global admin",
        ));
    }

    let current_groups = api.store().get_agent_groups(id)?;
    // Issue #112: refuse a save made from a stale snapshot. A request
    // without config_revision is applied unconditionally. Checked before
    // the membership rule below, so an operator whose modal is out of date
    // gets the conflict, not a permission error for a change they did not make.
    if json::contains(&body, "config_revision") {
        let sent: String = json::get_at(&body, "config_revision")?;
        if sent != agent_config_revision(&record, current_groups.clone())? {
            return Err(ApiError::conflict(
                "this agent's configuration was changed by someone else; reload it and apply your edits again",
            ));
        }
    }

    // Issue #62: group changes are explicit and validated. Only global
    // roles change an agent's groups; a group user may resubmit the
    // current list (the modal always sends it) but not alter it.
    let mut new_groups: Option<Vec<i64>> = None;
    if json::contains(&body, "group_ids") {
        let requested = parse_group_ids(json::at(&body, "group_ids")?)?;
        validation::require_valid(validation::check_count(
            "group_ids",
            requested.len(),
            limits::MAX_GROUP_IDS,
        ))?;
        if let Some(missing) = api.first_missing_group(&requested)? {
            return Err(ApiError::not_found(format!("group {missing} not found")));
        }
        if is_global_role(&session.role) {
            new_groups = Some(requested);
        } else {
            let mut sorted_requested = requested;
            let mut sorted_current = current_groups;
            sorted_requested.sort_unstable();
            sorted_requested.dedup();
            sorted_current.sort_unstable();
            if sorted_requested != sorted_current {
                return Err(ApiError::forbidden("only global users can change an agent's groups"));
            }
        }
    }

    let mut update = AgentConfigUpdate {
        collection_interval: interval,
        heartbeat_interval,
        process_limit,
        collector_config: config.clone(),
        runbook_markdown: None,
        group_ids: new_groups,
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
    // One transaction: a failed group assignment must not leave the
    // intervals, config and runbook half-saved (#72).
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
