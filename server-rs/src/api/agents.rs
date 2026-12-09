//! The agent routes: `GET /api/pending-enrollments`, `GET /api/agents`,
//! `POST /api/agents/:id/{approve,reject,groups,description,runbook}` and
//! `DELETE /api/agents/:id` (port of those routes in `server/api.cpp`).

use std::collections::HashMap;

use serde_json::{Map, Value, json};

use crate::json;
use crate::validation::{self, limits};

use super::Api;
use super::agent_config::agent_config_revision;
use super::auth::is_global_role;
use super::error::{ApiError, HandlerResult};
use super::helpers::{is_json_content_type, parse_group_ids, parse_json_body};
use super::render::agent_to_json;
use super::request::Request;
use super::response::Response;
use super::router::Routes;

pub(super) fn register(routes: &mut Routes) {
    routes.get("/api/pending-enrollments", list_pending_enrollments);
    routes.get("/api/agents", list_agents);
    routes.post("/api/agents/:id/approve", approve_agent);
    routes.post("/api/agents/:id/reject", reject_agent);
    routes.post("/api/agents/:id/groups", set_agent_groups);
    routes.delete("/api/agents/:id", delete_agent);
    routes.post("/api/agents/:id/description", set_description);
    routes.post("/api/agents/:id/runbook", set_runbook);
}

fn ok(res: &mut Response) -> HandlerResult {
    res.set_json(&json!({ "ok": true }));
    Ok(())
}

fn list_pending_enrollments(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    let session = api.require_role(req, "viewer")?;
    if !is_global_role(&session.role) {
        return Err(ApiError::forbidden("permission denied"));
    }
    let agents: Vec<Value> = api.store().list_pending_agents()?.iter().map(agent_to_json).collect();
    res.set_json(&Value::Array(agents));
    Ok(())
}

/// GET /api/agents: the approved agents the session may see.
fn list_agents(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    let session = api.require_role(req, "viewer")?;
    let agents = api.store().list_approved_agents()?;
    // agent_id -> {indicator: status}
    let mut indicator_statuses: HashMap<String, Map<String, Value>> = HashMap::new();
    for row in api.store().latest_indicator_status_all()? {
        indicator_statuses
            .entry(row.agent_id)
            .or_default()
            .insert(row.indicator, Value::String(row.new_status));
    }
    log::trace!("GET /api/agents returned {} agent(s)", agents.len());
    let mut list = Vec::new();
    for agent in &agents {
        if !api.can_access_agent(&session, &agent.agent_id)? {
            continue;
        }
        let mut item = agent_to_json(agent);
        let group_ids = api.store().get_agent_groups(&agent.agent_id)?;
        let revision = agent_config_revision(agent, group_ids.clone())?;
        // The status engine's verdict per indicator (issue #114), so the
        // dashboard shows what alerting acted on instead of re-deriving it.
        // The newest row of each indicator is its current status however
        // long ago it changed; the map is read once for the whole list.
        let indicator_status = indicator_statuses.get(&agent.agent_id).cloned().unwrap_or_default();
        if let Value::Object(map) = &mut item {
            map.insert("group_ids".to_string(), json!(group_ids));
            map.insert("config_revision".to_string(), Value::String(revision));
            map.insert("indicator_status".to_string(), Value::Object(indicator_status));
        }
        list.push(item);
    }
    res.set_json(&Value::Array(list));
    Ok(())
}

/// The route's caller must hold an operator role that is global.
fn require_global_operator(api: &Api, req: &Request) -> Result<(), ApiError> {
    let session = api.require_role(req, "operator")?;
    if !is_global_role(&session.role) {
        return Err(ApiError::forbidden("permission denied"));
    }
    Ok(())
}

fn approve_agent(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    require_global_operator(api, req)?;
    let id = req.path_param("id");
    let Some(pending) = api.store().get_agent(id)? else {
        return Err(ApiError::not_found("agent not found"));
    };
    // Validate everything before changing anything (issue #63). The
    // body must name the groups explicitly: [] means "no group",
    // visible to global roles only. There is no default group.
    let body = parse_json_body(req)?;
    if !json::contains(&body, "group_ids") {
        return Err(ApiError::bad_request("group_ids is required (use [] for no group)"));
    }
    let group_ids = parse_group_ids(json::at(&body, "group_ids")?)?;
    validation::require_valid(validation::check_count(
        "group_ids",
        group_ids.len(),
        limits::MAX_GROUP_IDS,
    ))?;
    if let Some(missing) = api.first_missing_group(&group_ids)? {
        return Err(ApiError::not_found(format!("group {missing} not found")));
    }
    if pending.approved || pending.rejected {
        return Err(ApiError::conflict("agent is not pending"));
    }
    // A CURVE key may be bound to one approved agent only: approving a
    // second record with the same key would rebind it in ZAP and cut
    // the original agent off. Enrollment already refuses duplicates;
    // this also covers records stored before that check existed. The
    // change lock makes the check, the approval and the ZAP binding one
    // step against other approvals and deletions (and the role check against
    // a role change).
    let (_change_guard, ()) = api.change_lock_authorized(|| require_global_operator(api, req))?;
    // The record is read again under the lock: one deleted while this request
    // waited, and enrolled again with another key, is approved with the key
    // it holds now, and that is the key bound in ZAP.
    let Some(pending) = api.store().get_agent(id)? else {
        return Err(ApiError::not_found("agent not found"));
    };
    if pending.approved || pending.rejected {
        return Err(ApiError::conflict("agent is not pending"));
    }
    if !pending.curve_public_key_z85.is_empty() {
        for other in api.store().list_approved_agents()? {
            if other.agent_id != id && other.curve_public_key_z85 == pending.curve_public_key_z85 {
                log::warn!(
                    "Refusing to approve agent id={id}: key already bound to agent_id={}",
                    other.agent_id
                );
                return Err(ApiError::conflict(
                    "public key already belongs to another approved agent",
                ));
            }
        }
    }
    api.change_window("approve_agent", id);
    log::info!("Approving agent id={id} group_count={}", group_ids.len());
    // Approval and group membership are one store transaction; false
    // means another request approved or rejected the agent first.
    if !api.store().approve_pending_agent(id, &group_ids)? {
        return Err(ApiError::conflict("agent is not pending"));
    }
    // SEC-04: bind the key to the agent it belongs to so ZAP can
    // report the authenticated identity for the data plane.
    api.zap().add_key(&pending.curve_public_key_z85, &pending.agent_id);
    log::debug!("Approved agent key added to ZAP id={id}");
    ok(res)
}

fn reject_agent(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    require_global_operator(api, req)?;
    let id = req.path_param("id");
    // The role is checked again under the change lock: an operator demoted
    // while this request waited for it rejects nothing.
    let (_change_guard, ()) = api.change_lock_authorized(|| require_global_operator(api, req))?;
    if api.store().get_agent(id)?.is_none() {
        return Err(ApiError::not_found("agent not found"));
    }
    log::info!("Rejecting agent id={id}");
    // Only a pending agent can be rejected, and the store decides that
    // atomically. A pending agent has no ZAP key yet (approval adds it),
    // so there is nothing to remove; removing it here could cut off an
    // approved agent that shares the key.
    if !api.store().reject_agent(id)? {
        return Err(ApiError::conflict("agent is not pending"));
    }
    ok(res)
}

/// POST /api/agents/:id/groups: replaces the agent's group membership.
fn set_agent_groups(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    require_global_operator(api, req)?;
    let id = req.path_param("id");
    if api.store().get_agent(id)?.is_none() {
        return Err(ApiError::not_found("agent not found"));
    }
    let body = parse_json_body(req)?;
    let group_ids = parse_group_ids(json::at(&body, "group_ids")?)?;
    validation::require_valid(validation::check_count(
        "group_ids",
        group_ids.len(),
        limits::MAX_GROUP_IDS,
    ))?;
    if let Some(missing) = api.first_missing_group(&group_ids)? {
        return Err(ApiError::not_found(format!("group {missing} not found")));
    }
    // A Configure save in progress writes the groups it read: the change
    // lock keeps this replacement from landing between its read and write.
    // The agent is looked up again under it, so an agent deleted while this
    // request waited is a 404 rather than a change to an agent that is gone.
    let (_change_guard, ()) = api.change_lock_authorized(|| {
        require_global_operator(api, req)?;
        match api.store().get_agent(id)? {
            Some(_) => Ok(()),
            None => Err(ApiError::not_found("agent not found")),
        }
    })?;
    api.store().set_agent_groups(id, &group_ids)?;
    log::info!("Updated agent groups id={id} group_count={}", group_ids.len());
    ok(res)
}

/// DELETE /api/agents/:id: removes an agent with its silences, maintenance
/// windows, runbooks and view references (one transaction in the store).
fn delete_agent(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    let id = req.path_param("id");
    // Admins only: deleting a host also revokes its key and erases its
    // history. This is also how an approved agent is revoked.
    api.require_agent_access(req, "admin", id)?;
    // Held from reading the key to removing it from ZAP: an approval of
    // another agent with the same key cannot bind it in between and then
    // lose it to this removal. It also covers the views the store rewrites.
    let (_change_guard, _) = api.change_lock_authorized(|| api.require_agent_access(req, "admin", id))?;
    let Some(record) = api.store().get_agent(id)? else {
        return Err(ApiError::not_found("agent not found"));
    };
    log::info!("Deleting agent id={id}");
    // The store removes the agent in one transaction; only once that has
    // committed is its key taken out of ZAP. A failed delete (rolled back)
    // leaves the agent and its key as they were.
    api.store().delete_agent(id)?;
    api.change_window("delete_agent", id);
    // Only the agent the key is bound to owns it: a legacy record that shares
    // an approved agent's key is deleted without revoking that agent.
    if api.zap().remove_key_bound_to(&record.curve_public_key_z85, id) {
        log::debug!("Deleted agent key removed from ZAP id={id}");
    }
    ok(res)
}

/// POST /api/agents/:id/description: sets the agent description.
fn set_description(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    let session = api.require_role(req, "operator")?;
    let id = req.path_param("id");
    api.require_agent_access(req, "operator", id)?;
    if !is_json_content_type(req) {
        return Err(ApiError::UnsupportedMediaType(
            "Content-Type must be application/json".to_string(),
        ));
    }
    let body = parse_json_body(req)?;
    let description: String = json::value(&body, "description", String::new())?;
    validation::require_valid(validation::check_text(
        "description",
        &description,
        limits::NOTE_BYTES,
        false,
    ))?;
    // Access is checked again under the change lock, so nothing is written
    // for a caller whose access was revoked while it waited.
    let (_change_guard, _) = api.change_lock_authorized(|| api.require_agent_access(req, "operator", id))?;
    api.store().set_agent_description(id, &description)?;
    log::info!("Set agent description agent_id={id} by={}", session.username);
    ok(res)
}

/// POST /api/agents/:id/runbook: sets the agent's runbook text.
fn set_runbook(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    api.require_role(req, "operator")?;
    let id = req.path_param("id");
    api.require_agent_access(req, "operator", id)?;
    if !is_json_content_type(req) {
        return Err(ApiError::UnsupportedMediaType(
            "Content-Type must be application/json".to_string(),
        ));
    }
    let body = parse_json_body(req)?;
    let markdown: String = json::value(&body, "markdown", String::new())?;
    validation::require_valid(validation::check_text(
        "markdown",
        &markdown,
        limits::MARKDOWN_BYTES,
        false,
    ))?;
    // Same lock as the Configure save, which writes the runbook from a
    // record it read earlier: without it that save could revert this one.
    let (_change_guard, session) = api.change_lock_authorized(|| api.require_agent_access(req, "operator", id))?;
    api.store().set_agent_runbook(id, &markdown)?;
    log::info!("Set agent runbook agent_id={id} by={}", session.username);
    ok(res)
}
