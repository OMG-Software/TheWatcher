//! `/api/views`: list, create, read, update and delete (the view routes of
//! `server/api.cpp`). Who sees and who edits a view is decided by
//! `Api::view_visible_to_session` and `Api::can_modify_view`.

use serde_json::{Value, json};

use crate::json;
use crate::store::{SessionRecord, ViewRecord};
use crate::validation::{self, limits};

use super::Api;
use super::auth::is_global_role;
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
        "owner_username": view.owner_username,
        "is_public": view.is_public,
        "group_id": view.group_id,
        "agent_ids": view.agent_ids,
        "created_at": view.created_at,
    })
}

/// A view as the session may see it: group-scoped users only get the agent
/// ids they can access themselves (issue #163), so a view never reveals an
/// agent of another group.
fn view_for_session(api: &Api, session: &SessionRecord, view: &ViewRecord) -> Result<Value, ApiError> {
    let mut out = view_to_json(view);
    if !is_global_role(&session.role) {
        let mut visible_ids = Vec::new();
        for agent_id in &view.agent_ids {
            if api.can_access_agent(session, agent_id)? {
                visible_ids.push(agent_id.as_str());
            }
        }
        out["agent_ids"] = json!(visible_ids);
    }
    Ok(out)
}

/// 404 when the view names an agent or group that does not exist.
fn view_references_exist(api: &Api, agent_ids: &[String], group_id: i64) -> Result<(), ApiError> {
    for agent_id in agent_ids {
        if api.store().get_agent(agent_id)?.is_none() {
            return Err(ApiError::not_found(format!("agent {agent_id} not found")));
        }
    }
    if group_id > 0 && api.first_missing_group(&[group_id])?.is_some() {
        return Err(ApiError::not_found(format!("group {group_id} not found")));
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

/// Checks the group a view is being given. Global operators may use group 0
/// (no group) or any group (whether it exists is answered 404 by
/// `view_references_exist`); group users only their own groups.
fn require_assignable_view_group(api: &Api, session: &SessionRecord, group_id: i64) -> Result<(), ApiError> {
    if group_id < 0 {
        return Err(ApiError::bad_request("group_id must not be negative"));
    }
    if is_global_role(&session.role) {
        return Ok(());
    }
    if !api.user_group_set(session.user_id)?.contains(&group_id) {
        return Err(ApiError::bad_request("view group is outside the user's groups"));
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

/// SEC-11: a view may only reference agents the session can see.
fn require_agents_accessible(api: &Api, session: &SessionRecord, agent_ids: &[String]) -> Result<(), ApiError> {
    if is_global_role(&session.role) {
        return Ok(());
    }
    for agent_id in agent_ids {
        if !api.can_access_agent(session, agent_id)? {
            return Err(ApiError::bad_request("view references an agent outside your access"));
        }
    }
    Ok(())
}

/// GET /api/views: the views this session may see (see `view_visible_to_session`).
fn list_views(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    let session = api.require_role(req, "viewer")?;
    let mut out = Vec::new();
    for view in api.store().list_views(0)? {
        if api.view_visible_to_session(&session, &view)? {
            out.push(view_for_session(api, &session, &view)?);
        }
    }
    res.set_json(&Value::Array(out));
    Ok(())
}

/// POST /api/views: create a view (operator+).
fn create_view(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    let session = api.require_role(req, "operator")?;
    let body = parse_json_body(req)?;
    let mut rec = ViewRecord {
        name: json::get_at(&body, "name")?,
        owner_user_id: session.user_id,
        is_public: json::value(&body, "is_public", false)?,
        group_id: json::value(&body, "group_id", 0_i64)?,
        ..ViewRecord::default()
    };
    if let Some(agent_ids) = read_agent_ids(&body)? {
        rec.agent_ids = agent_ids;
    }
    validate_view_name(&rec.name)?;
    validate_view_agents(&rec.agent_ids)?;
    // From the access checks to the insert, as update and delete do: a change
    // of the agent's or the user's groups or role, or an agent deletion
    // (which rewrites views), lands wholly before the checks or after the
    // insert, so the view is never written on access that was revoked in
    // between. The role is read again under the lock for the same reason.
    let (_change_guard, session) = api.change_lock_authorized(|| api.require_role(req, "operator"))?;
    require_assignable_view_group(api, &session, rec.group_id)?;
    require_agents_accessible(api, &session, &rec.agent_ids)?;
    view_references_exist(api, &rec.agent_ids, rec.group_id)?;
    rec.created_at = now_ms();
    rec.view_id = api.store().create_view(&rec)?;
    rec.owner_username = session.username.clone();
    res.status = 201;
    res.set_json(&view_for_session(api, &session, &rec)?);
    Ok(())
}

/// GET /api/views/:id
fn get_view(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    let session = api.require_role(req, "viewer")?;
    let view_id = req.path_id()?;
    let Some(view) = api.store().get_view(view_id)? else {
        return Err(ApiError::not_found("not found"));
    };
    if !api.view_visible_to_session(&session, &view)? {
        return Err(ApiError::forbidden("forbidden"));
    }
    res.set_json(&view_for_session(api, &session, &view)?);
    Ok(())
}

/// PUT /api/views/:id: update (see `can_modify_view`).
fn update_view(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    api.require_role(req, "operator")?;
    let view_id = req.path_id()?;
    // From the read to the write: the request changes only the fields it
    // sends, so a concurrent change to another field must not be overwritten
    // with this read's copy, and the permission check (on the role as it is
    // now) must still hold when the write lands.
    let (_change_guard, session) = api.change_lock_authorized(|| api.require_role(req, "operator"))?;
    let Some(mut existing) = api.store().get_view(view_id)? else {
        return Err(ApiError::not_found("not found"));
    };
    if !api.can_modify_view(&session, &existing)? {
        return Err(ApiError::forbidden("forbidden"));
    }
    let body = parse_json_body(req)?;
    let stored_agent_ids = existing.agent_ids.clone();
    existing.name = json::value(&body, "name", existing.name.clone())?;
    existing.is_public = json::value(&body, "is_public", existing.is_public)?;
    // Only a changed group is checked, so a group user can keep editing
    // a legacy ungrouped view they own without being able to create one.
    let new_group = json::value(&body, "group_id", existing.group_id)?;
    if new_group != existing.group_id {
        require_assignable_view_group(api, &session, new_group)?;
    }
    existing.group_id = new_group;
    if let Some(mut requested) = read_agent_ids(&body)? {
        // Only what the request supplies is validated: a rename must not fail on a
        // legacy agent list it did not touch.
        validate_view_agents(&requested)?;
        // SEC-11: a view may only reference agents its editor can see.
        if !is_global_role(&session.role) {
            require_agents_accessible(api, &session, &requested)?;
            // The editor was never shown the agents they cannot access
            // (issue #163), so their list cannot mean "remove these":
            // keep them.
            for agent_id in &existing.agent_ids {
                if !api.can_access_agent(&session, agent_id)? && !requested.contains(agent_id) {
                    requested.push(agent_id.clone());
                }
            }
        }
        existing.agent_ids = requested;
    }
    if json::contains(&body, "name") {
        validate_view_name(&existing.name)?;
    }
    // Only references the request adds are checked, so a view that still holds
    // an old stale id can be renamed or re-saved with it.
    let added_agent_ids: Vec<String> = if json::contains(&body, "agent_ids") {
        existing
            .agent_ids
            .iter()
            .filter(|agent_id| !stored_agent_ids.contains(agent_id))
            .cloned()
            .collect()
    } else {
        Vec::new()
    };
    let checked_group = if json::contains(&body, "group_id") {
        existing.group_id
    } else {
        0
    };
    view_references_exist(api, &added_agent_ids, checked_group)?;
    api.change_window("update_view", &view_id.to_string());
    api.store().update_view(&existing)?;
    res.set_json(&view_for_session(api, &session, &existing)?);
    Ok(())
}

/// DELETE /api/views/:id (see `can_modify_view`).
fn delete_view(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    api.require_role(req, "operator")?;
    let view_id = req.path_id()?;
    // The permission check is made on the view, and the role, as they are
    // when it is deleted.
    let (_change_guard, session) = api.change_lock_authorized(|| api.require_role(req, "operator"))?;
    let Some(existing) = api.store().get_view(view_id)? else {
        return Err(ApiError::not_found("not found"));
    };
    if !api.can_modify_view(&session, &existing)? {
        return Err(ApiError::forbidden("forbidden"));
    }
    api.store().delete_view(view_id)?;
    res.set_json(&json!({ "ok": true }));
    Ok(())
}
