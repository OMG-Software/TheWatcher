//! The agent routes: `GET /api/pending-enrollments`, `GET /api/agents`,
//! `POST /api/agents/:id/{approve,reject,description,runbook}` and
//! `DELETE /api/agents/:id` (port of those routes in `server/api.cpp`). Each
//! works on the agents of the session's tenant only (ADR-0018).

use std::collections::HashMap;

use serde_json::{Map, Value, json};

use crate::access::Level;
use crate::json;
use crate::validation::{self, limits};

use super::Api;
use super::agent_config::agent_config_revision;
use super::error::{ApiError, HandlerResult};
use super::helpers::{is_json_content_type, parse_json_body};
use super::render::agent_to_json;
use super::request::Request;
use super::response::Response;
use super::router::Routes;

pub(super) fn register(routes: &mut Routes) {
    routes.get("/api/pending-enrollments", list_pending_enrollments);
    routes.get("/api/agents", list_agents);
    routes.post("/api/agents/:id/approve", approve_agent);
    routes.post("/api/agents/:id/reject", reject_agent);
    routes.delete("/api/agents/:id", delete_agent);
    routes.post("/api/agents/:id/description", set_description);
    routes.post("/api/agents/:id/runbook", set_runbook);
}

fn ok(res: &mut Response) -> HandlerResult {
    res.set_json(&json!({ "ok": true }));
    Ok(())
}

/// GET /api/pending-enrollments: the tenant's agents waiting for approval.
fn list_pending_enrollments(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    let session = api.require_level(req, Level::Viewer)?;
    let agents: Vec<Value> = api
        .store()
        .list_pending_agents()?
        .iter()
        .filter(|agent| agent.tenant_id == session.tenant_id)
        .map(agent_to_json)
        .collect();
    res.set_json(&Value::Array(agents));
    Ok(())
}

/// GET /api/agents: the tenant's approved agents.
fn list_agents(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    let session = api.require_level(req, Level::Viewer)?;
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
    for agent in agents.iter().filter(|agent| agent.tenant_id == session.tenant_id) {
        let mut item = agent_to_json(agent);
        let revision = agent_config_revision(agent)?;
        // The status engine's verdict per indicator (issue #114), so the
        // dashboard shows what alerting acted on instead of re-deriving it.
        // The newest row of each indicator is its current status however
        // long ago it changed; the map is read once for the whole list.
        let indicator_status = indicator_statuses.get(&agent.agent_id).cloned().unwrap_or_default();
        if let Value::Object(map) = &mut item {
            map.insert("config_revision".to_string(), Value::String(revision));
            map.insert("indicator_status".to_string(), Value::Object(indicator_status));
        }
        list.push(item);
    }
    res.set_json(&Value::Array(list));
    Ok(())
}

/// POST /api/agents/:id/approve: an operator approves a pending agent of
/// their tenant. The agent joined the tenant when it enrolled; approval only
/// lets it in.
fn approve_agent(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    let id = req.path_param("id");
    api.require_agent_access(req, Level::Operator, id)?;
    let Some(pending) = api.store().get_agent(id)? else {
        return Err(ApiError::not_found("agent not found"));
    };
    if pending.approved || pending.rejected {
        return Err(ApiError::conflict("agent is not pending"));
    }
    // A CURVE key may be bound to one approved agent only: approving a
    // second record with the same key would rebind it in ZAP and cut
    // the original agent off. Enrollment already refuses duplicates;
    // this also covers records stored before that check existed. The
    // change lock makes the check, the approval and the ZAP binding one
    // step against other approvals and deletions (and the level check
    // against a change of groups). Keys are checked across every tenant: ZAP
    // binds a key to one agent on the whole server (ADR-0022).
    let (_change_guard, _) = api.change_lock_authorized(|| api.require_agent_access(req, Level::Operator, id))?;
    // The record is read again under the lock: one deleted while this request
    // waited, and enrolled again with another key, is approved with the key
    // it holds now, and that is the key bound in ZAP.
    let Some(pending) = api.store().get_agent(id)? else {
        return Err(ApiError::not_found("agent not found"));
    };
    if pending.approved || pending.rejected {
        return Err(ApiError::conflict("agent is not pending"));
    }
    // A suspended tenant's agents are cut off until it is resumed, so none
    // of them is approved and bound in ZAP meanwhile; the suspension holds
    // the change lock too, so it cannot pass this check.
    if api.store().tenant_suspended(pending.tenant_id)? == Some(true) {
        return Err(ApiError::conflict("the agent's tenant is suspended"));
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
    log::info!("Approving agent id={id} tenant_id={}", pending.tenant_id);
    // False means another request approved or rejected the agent first.
    if !api.store().approve_pending_agent(id)? {
        return Err(ApiError::conflict("agent is not pending"));
    }
    // SEC-04: bind the key to the agent it belongs to so ZAP can
    // report the authenticated identity for the data plane.
    api.zap().add_key(&pending.curve_public_key_z85, &pending.agent_id);
    log::debug!("Approved agent key added to ZAP id={id}");
    ok(res)
}

/// POST /api/agents/:id/reject: an operator turns away a pending agent of
/// their tenant.
fn reject_agent(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    let id = req.path_param("id");
    api.require_agent_access(req, Level::Operator, id)?;
    // The level is checked again under the change lock: an operator taken out
    // of the operator group while this request waited rejects nothing.
    let (_change_guard, _) = api.change_lock_authorized(|| api.require_agent_access(req, Level::Operator, id))?;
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

/// DELETE /api/agents/:id: removes an agent with its silences, maintenance
/// windows, runbooks and view references (one transaction in the store).
fn delete_agent(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    let id = req.path_param("id");
    // Admins of the tenant only: deleting a host also revokes its key and erases its
    // history. This is also how an approved agent is revoked.
    api.require_agent_access(req, Level::Admin, id)?;
    // Held from reading the key to removing it from ZAP: an approval of
    // another agent with the same key cannot bind it in between and then
    // lose it to this removal. It also covers the views the store rewrites.
    let (_change_guard, _) = api.change_lock_authorized(|| api.require_agent_access(req, Level::Admin, id))?;
    let Some(record) = api.store().get_agent(id)? else {
        return Err(ApiError::not_found("agent not found"));
    };
    log::info!("Deleting agent id={id}");
    // The store removes the agent in one transaction; only once that has
    // committed is its key taken out of ZAP. A failed delete (rolled back)
    // leaves the agent and its key as they were.
    api.store().delete_agent(id)?;
    // An agent enrolled later under the same id starts owed nothing.
    api.settle_resume(id);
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
    let session = api.require_level(req, Level::Operator)?;
    let id = req.path_param("id");
    api.require_agent_access(req, Level::Operator, id)?;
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
    let (_change_guard, _) = api.change_lock_authorized(|| api.require_agent_access(req, Level::Operator, id))?;
    api.store().set_agent_description(id, &description)?;
    log::info!("Set agent description agent_id={id} by={}", session.login);
    ok(res)
}

/// POST /api/agents/:id/runbook: sets the agent's runbook text.
fn set_runbook(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    api.require_level(req, Level::Operator)?;
    let id = req.path_param("id");
    api.require_agent_access(req, Level::Operator, id)?;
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
    let (_change_guard, session) = api.change_lock_authorized(|| api.require_agent_access(req, Level::Operator, id))?;
    api.store().set_agent_runbook(id, &markdown)?;
    log::info!("Set agent runbook agent_id={id} by={}", session.login);
    ok(res)
}
