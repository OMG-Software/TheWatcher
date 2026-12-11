//! `/api/views`: list, create, read, update and delete (the view routes of
//! `server/api.cpp`). A view belongs to its tenant: it is its owner's, or the
//! whole tenant's when public, and names only the tenant's agents. Who sees
//! and who edits a view is decided by `view_visible_to_session` and
//! `can_modify_view` (ADR-0019).

use serde_json::{Value, json};

use crate::access::Level;
use crate::json;
use crate::store::{SessionRecord, ViewRecord};
use crate::validation::{self, limits};

use super::Api;
use super::auth::{can_modify_view, view_visible_to_session};
use super::error::{ApiError, HandlerResult};
use super::helpers::{now_ms, parse_json_body};
use super::request::Request;
use super::response::Response;
use super::router::Routes;

pub(super) fn register(routes: &mut Routes) {
    routes.get("/api/views", list_views);
    routes.post("/api/views", create_view);
    routes.get("/api/views/:id", get_view);
    routes.put("/api/views/:id", update_view);
    routes.delete("/api/views/:id", delete_view);
}

fn view_to_json(view: &ViewRecord) -> Value {
    json!({
        "view_id": view.view_id,
        "name": view.name,
        "owner_user_id": view.owner_user_id,
        "owner_login": view.owner_login,
        "is_public": view.is_public,
        "agent_ids": view.agent_ids,
        "created_at": view.created_at,
    })
}

/// SEC-11: a view may only name agents of the session's tenant: 404 for an
/// unknown agent, 400 for another tenant's.
fn require_tenant_agents(api: &Api, session: &SessionRecord, agent_ids: &[String]) -> Result<(), ApiError> {
    for agent_id in agent_ids {
        match api.store().get_agent(agent_id)? {
            None => return Err(ApiError::not_found(format!("agent {agent_id} not found"))),
            Some(agent) if agent.tenant_id != session.tenant_id => {
                return Err(ApiError::bad_request("view references an agent outside your tenant"));
            }
            Some(_) => {}
        }
    }
    Ok(())
}

/// Size limits for a view's name (400 when exceeded).
fn validate_view_name(name: &str) -> Result<(), ApiError> {
    Ok(validation::require_valid(validation::check_text(
        "name",
        name,
        limits::NAME_BYTES,
        true,
    ))?)
}

/// Size limits for a view's agent list (400 when exceeded).
fn validate_view_agents(agent_ids: &[String]) -> Result<(), ApiError> {
    validation::require_valid(validation::check_count(
        "agent_ids",
        agent_ids.len(),
        limits::MAX_IDS_PER_REQUEST,
    ))?;
    for agent_id in agent_ids {
        validation::require_valid(validation::check_text(
            "agent_ids entry",
            agent_id,
            limits::AGENT_ID_BYTES,
            true,
        ))?;
    }
    Ok(())
}

/// The `agent_ids` of a body: absent is `None`, anything but an array of
/// strings is a 400.
fn read_agent_ids(body: &Value) -> Result<Option<Vec<String>>, ApiError> {
    if !json::contains(body, "agent_ids") {
        return Ok(None);
    }
    let value = json::at(body, "agent_ids")?;
    if !value.is_array() {
        return Err(ApiError::bad_request("agent_ids must be an array of agent ids"));
    }
    Ok(Some(json::get(value)?))
}

/// GET /api/views: the tenant's views this session may see: its own and the
/// public ones.
fn list_views(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    let session = api.require_level(req, Level::Viewer)?;
    let out: Vec<Value> = api
        .store()
        .list_views(session.tenant_id, session.user_id)?
        .iter()
        .map(view_to_json)
        .collect();
    res.set_json(&Value::Array(out));
    Ok(())
}

/// POST /api/views: create a view (operator+).
fn create_view(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    let session = api.require_level(req, Level::Operator)?;
    let body = parse_json_body(req)?;
    let mut rec = ViewRecord {
        tenant_id: session.tenant_id,
        name: json::get_at(&body, "name")?,
        owner_user_id: session.user_id,
        is_public: json::value(&body, "is_public", false)?,
        ..ViewRecord::default()
    };
    if let Some(agent_ids) = read_agent_ids(&body)? {
        rec.agent_ids = agent_ids;
    }
    validate_view_name(&rec.name)?;
    validate_view_agents(&rec.agent_ids)?;
    // From the access checks to the insert, as update and delete do: a change
    // of the user's groups, or an agent deletion (which rewrites views), lands
    // wholly before the checks or after the insert, so the view is never
    // written on access that was revoked in between. The level is read again
    // under the lock for the same reason.
    let (_change_guard, session) = api.change_lock_authorized(|| api.require_level(req, Level::Operator))?;
    require_tenant_agents(api, &session, &rec.agent_ids)?;
    rec.created_at = now_ms();
    rec.view_id = api.store().create_view(&rec)?;
    rec.owner_login = session.login.clone();
    res.status = 201;
    res.set_json(&view_to_json(&rec));
    Ok(())
}

/// GET /api/views/:id
fn get_view(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    let session = api.require_level(req, Level::Viewer)?;
    let view_id = req.path_id()?;
    let Some(view) = api.store().get_view(view_id)? else {
        return Err(ApiError::not_found("not found"));
    };
    if !view_visible_to_session(&session, &view) {
        return Err(ApiError::forbidden("forbidden"));
    }
    res.set_json(&view_to_json(&view));
    Ok(())
}

/// PUT /api/views/:id: update (see `can_modify_view`). Its owner edits it at
/// any level, but making a private view public needs an operator or admin: it
/// shows the view to the whole tenant, which is why creating one needs them.
fn update_view(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    api.require_level(req, Level::Viewer)?;
    let view_id = req.path_id()?;
    // From the read to the write: the request changes only the fields it
    // sends, so a concurrent change to another field must not be overwritten
    // with this read's copy, and the permission check (on the level as it is
    // now) must still hold when the write lands.
    let (_change_guard, session) = api.change_lock_authorized(|| api.require_level(req, Level::Viewer))?;
    let Some(mut existing) = api.store().get_view(view_id)? else {
        return Err(ApiError::not_found("not found"));
    };
    if !can_modify_view(&session, &existing) {
        return Err(ApiError::forbidden("forbidden"));
    }
    let body = parse_json_body(req)?;
    let is_public = json::value(&body, "is_public", existing.is_public)?;
    if is_public && !existing.is_public && session.level < Level::Operator {
        return Err(ApiError::forbidden("only an operator or admin can make a view public"));
    }
    existing.name = json::value(&body, "name", existing.name.clone())?;
    existing.is_public = is_public;
    if json::contains(&body, "name") {
        validate_view_name(&existing.name)?;
    }
    if let Some(requested) = read_agent_ids(&body)? {
        // Only what the request supplies is validated, and of its agents only
        // those it adds are looked up, so a view that still holds a stale id
        // can be renamed or saved again with it.
        validate_view_agents(&requested)?;
        let added: Vec<String> = requested
            .iter()
            .filter(|agent_id| !existing.agent_ids.contains(agent_id))
            .cloned()
            .collect();
        require_tenant_agents(api, &session, &added)?;
        existing.agent_ids = requested;
    }
    api.change_window("update_view", &view_id.to_string());
    api.store().update_view(&existing)?;
    res.set_json(&view_to_json(&existing));
    Ok(())
}

/// DELETE /api/views/:id (see `can_modify_view`): its owner at any level.
fn delete_view(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    api.require_level(req, Level::Viewer)?;
    let view_id = req.path_id()?;
    // The permission check is made on the view, and the level, as they are
    // when it is deleted.
    let (_change_guard, session) = api.change_lock_authorized(|| api.require_level(req, Level::Viewer))?;
    let Some(existing) = api.store().get_view(view_id)? else {
        return Err(ApiError::not_found("not found"));
    };
    if !can_modify_view(&session, &existing) {
        return Err(ApiError::forbidden("forbidden"));
    }
    api.store().delete_view(view_id)?;
    res.set_json(&json!({ "ok": true }));
    Ok(())
}
