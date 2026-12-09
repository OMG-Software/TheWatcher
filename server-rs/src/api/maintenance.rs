//! `GET`/`POST /api/maintenance-windows` and `DELETE /api/maintenance-windows/:id`
//! (port of those routes in `server/api.cpp`).

use serde_json::{Value, json};

use crate::json;
use crate::store::{MaintenanceWindowRecord, SessionRecord};
use crate::validation::{self, limits};

use super::Api;
use super::auth::is_global_role;
use super::error::{ApiError, HandlerResult};
use super::helpers::{check_timestamp, is_json_content_type, json_integer, now_ms, parse_json_body};
use super::render::maintenance_window_to_json;
use super::request::Request;
use super::response::Response;
use super::router::Routes;

pub(super) fn register(routes: &mut Routes) {
    routes.get("/api/maintenance-windows", list_windows);
    routes.post("/api/maintenance-windows", create_window);
    routes.delete("/api/maintenance-windows/:id", delete_window);
}

const OUTSIDE_GROUPS: &str = "maintenance window is outside the user's groups";

fn list_windows(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    let session = api.require_role(req, "viewer")?;
    let mut list = Vec::new();
    for window in api.store().list_maintenance_windows()? {
        // A "*" window covers every agent, so group users see it too (read-only).
        if is_global_role(&session.role)
            || window.agent_id == "*"
            || api.can_access_agent(&session, &window.agent_id)?
        {
            list.push(maintenance_window_to_json(&window));
        }
    }
    res.set_json(&Value::Array(list));
    Ok(())
}

fn create_window(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    let session = api.require_role(req, "operator")?;
    if !is_json_content_type(req) {
        return Err(ApiError::UnsupportedMediaType(
            "Content-Type must be application/json".to_string(),
        ));
    }
    let body = parse_json_body(req)?;
    let mut record = MaintenanceWindowRecord {
        agent_id: json::value(&body, "agent_id", "*".to_string())?,
        start_ms: json_integer(json::at(&body, "start_ms")?, "start_ms")?,
        end_ms: json_integer(json::at(&body, "end_ms")?, "end_ms")?,
        reason: json::value(&body, "reason", String::new())?,
        ..MaintenanceWindowRecord::default()
    };
    // The id is checked before the scope lookup uses it: PostgreSQL cannot
    // look up an id with a NUL byte, and every caller gets the same 400.
    validation::require_valid(validation::check_text(
        "agent_id",
        &record.agent_id,
        limits::AGENT_ID_BYTES,
        false,
    ))?;
    require_window_scope(api, &session, &record.agent_id)?;
    api.check_body_agent(&record.agent_id, true)?;
    validation::require_valid(validation::check_text(
        "reason",
        &record.reason,
        limits::REASON_BYTES,
        false,
    ))?;
    validation::require_valid(check_timestamp("start_ms", record.start_ms))?;
    validation::require_valid(check_timestamp("end_ms", record.end_ms))?;
    if record.end_ms <= record.start_ms {
        return Err(ApiError::bad_request("end_ms must be after start_ms"));
    }
    // The scope is checked again under the change lock, on the caller's role
    // and groups and the agent as they are now: nothing is written on access
    // revoked while the request waited.
    let (_change_guard, session) = api.change_lock_authorized(|| {
        let session = api.require_role(req, "operator")?;
        require_window_scope(api, &session, &record.agent_id)?;
        api.check_body_agent(&record.agent_id, true)?;
        Ok(session)
    })?;
    record.created_by = session.username;
    record.created_at = now_ms();
    let window_id = api.store().create_maintenance_window(&record)?;
    res.set_json(&json!({ "window_id": window_id }));
    Ok(())
}

fn delete_window(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    let session = api.require_role(req, "operator")?;
    let window_id = req.path_id()?;
    require_deletable_window(api, &session, window_id)?;
    // Checked again under the change lock, on the window and the caller's
    // role and groups as they are now.
    let (_change_guard, ()) = api.change_lock_authorized(|| {
        let session = api.require_role(req, "operator")?;
        require_deletable_window(api, &session, window_id)
    })?;
    api.store().delete_maintenance_window(window_id)?;
    res.set_json(&json!({ "ok": true }));
    Ok(())
}

/// A group user may only manage windows of agents in its groups, never the
/// `*` window that covers every agent.
fn require_window_scope(api: &Api, session: &SessionRecord, agent_id: &str) -> Result<(), ApiError> {
    if !is_global_role(&session.role) && (agent_id == "*" || !api.can_access_agent(session, agent_id)?) {
        return Err(ApiError::forbidden(OUTSIDE_GROUPS));
    }
    Ok(())
}

/// Window `window_id` exists (404) and is within `session`'s scope (403).
fn require_deletable_window(api: &Api, session: &SessionRecord, window_id: i64) -> Result<(), ApiError> {
    let windows = api.store().list_maintenance_windows()?;
    let Some(found) = windows.iter().find(|window| window.window_id == window_id) else {
        return Err(ApiError::not_found("maintenance window not found"));
    };
    require_window_scope(api, session, &found.agent_id)
}
