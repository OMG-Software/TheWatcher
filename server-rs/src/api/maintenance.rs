//! `GET`/`POST /api/maintenance-windows` and `DELETE /api/maintenance-windows/:id`
//! (port of those routes in `server/api.cpp`).

use serde_json::{Value, json};

use crate::access::Level;
use crate::json;
use crate::store::{MaintenanceWindowRecord, SessionRecord};
use crate::validation::{self, limits};

use super::Api;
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

const OUTSIDE_TENANT: &str = "maintenance window is outside your tenant";

/// GET /api/maintenance-windows: the tenant's windows (viewer+).
fn list_windows(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    let session = api.require_level(req, Level::Viewer)?;
    let list: Vec<Value> = api
        .store()
        .list_maintenance_windows(session.tenant_id)?
        .iter()
        .map(maintenance_window_to_json)
        .collect();
    res.set_json(&Value::Array(list));
    Ok(())
}

/// POST /api/maintenance-windows: an operator schedules a window for an
/// agent of the tenant, or `*` for all of them.
fn create_window(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    let session = api.require_level(req, Level::Operator)?;
    if !is_json_content_type(req) {
        return Err(ApiError::UnsupportedMediaType(
            "Content-Type must be application/json".to_string(),
        ));
    }
    let body = parse_json_body(req)?;
    let mut record = MaintenanceWindowRecord {
        tenant_id: session.tenant_id,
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
    // The scope is checked again under the change lock, on the caller's
    // level and the agent as they are now: nothing is written on access
    // revoked while the request waited.
    let (_change_guard, session) = api.change_lock_authorized(|| {
        let session = api.require_level(req, Level::Operator)?;
        require_window_scope(api, &session, &record.agent_id)?;
        api.check_body_agent(&record.agent_id, true)?;
        Ok(session)
    })?;
    record.created_by = session.login;
    record.created_at = now_ms();
    let window_id = api.store().create_maintenance_window(&record)?;
    res.set_json(&json!({ "window_id": window_id }));
    Ok(())
}

fn delete_window(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    let session = api.require_level(req, Level::Operator)?;
    let window_id = req.path_id()?;
    require_deletable_window(api, &session, window_id)?;
    // Checked again under the change lock, on the window and the caller's
    // level as they are now.
    let (_change_guard, ()) = api.change_lock_authorized(|| {
        let session = api.require_level(req, Level::Operator)?;
        require_deletable_window(api, &session, window_id)
    })?;
    api.store().delete_maintenance_window(window_id)?;
    res.set_json(&json!({ "ok": true }));
    Ok(())
}

/// A window names an agent of the session's tenant, or `*` for all of them.
fn require_window_scope(api: &Api, session: &SessionRecord, agent_id: &str) -> Result<(), ApiError> {
    api.require_tenant_agent_or_wildcard(session, agent_id, OUTSIDE_TENANT)
}

/// Window `window_id` exists (404) and is the session's tenant's (403).
fn require_deletable_window(api: &Api, session: &SessionRecord, window_id: i64) -> Result<(), ApiError> {
    let Some(found) = api.store().get_maintenance_window(window_id)? else {
        return Err(ApiError::not_found("maintenance window not found"));
    };
    if found.tenant_id != session.tenant_id {
        return Err(ApiError::forbidden(OUTSIDE_TENANT));
    }
    Ok(())
}
