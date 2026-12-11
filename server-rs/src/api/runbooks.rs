//! `/api/runbooks`: list, create and delete (the runbook routes of
//! `server/api.cpp`).

use serde_json::{Value, json};

use crate::access::Level;
use crate::indicators;
use crate::json;
use crate::runbook::is_valid_runbook_url;
use crate::store::{RunbookRecord, SessionRecord};
use crate::validation::{self, limits};

use super::Api;
use super::error::{ApiError, HandlerResult};
use super::helpers::{now_ms, parse_json_body};
use super::render::runbook_to_json;
use super::request::Request;
use super::response::Response;
use super::router::Routes;

pub(super) fn register(routes: &mut Routes) {
    routes.get("/api/runbooks", list_runbooks);
    routes.post("/api/runbooks", create_runbook);
    routes.delete("/api/runbooks/:id", delete_runbook);
}

/// GET /api/runbooks: the tenant's runbooks, generic and per agent (viewer+).
fn list_runbooks(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    let session = api.require_level(req, Level::Viewer)?;
    let out: Vec<Value> = api
        .store()
        .list_runbooks(session.tenant_id)?
        .iter()
        .map(runbook_to_json)
        .collect();
    res.set_json(&Value::Array(out));
    Ok(())
}

/// POST /api/runbooks: create a runbook link. A generic runbook (no
/// agent_id), which covers every agent of the tenant, needs an admin; one
/// scoped to an agent needs an operator, and the agent must be the tenant's.
fn create_runbook(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    let session = api.require_level(req, Level::Operator)?;
    let body = parse_json_body(req)?;
    // SEC-11: an optional agent_id scopes the runbook to one agent of the
    // tenant.
    let agent_id: String = json::value(&body, "agent_id", String::new())?;
    // Refused before any lookup, as every other agent id in a body is: the
    // store cannot be asked for an id with a NUL byte (PostgreSQL cannot bind
    // it). Its length is left to the lookup, which finds no agent (404), as
    // in the C++ server.
    validation::require_valid(validation::check_no_nul("agent_id", &agent_id))?;
    require_runbook_scope(api, &session, &agent_id)?;
    let mut rec = RunbookRecord {
        tenant_id: session.tenant_id,
        agent_id,
        indicator: indicators::canonical(&json::value(&body, "indicator", "*".to_string())?),
        status: json::get_at(&body, "status")?,
        url: json::get_at(&body, "url")?,
        notes: json::value(&body, "notes", String::new())?,
        created_by: session.login.clone(),
        created_at: now_ms(),
        ..RunbookRecord::default()
    };
    validation::require_valid(validation::check_text(
        "indicator",
        &rec.indicator,
        limits::INDICATOR_BYTES,
        true,
    ))?;
    validation::require_valid(validation::check_text("url", &rec.url, limits::URL_BYTES, true))?;
    validation::require_valid(validation::check_text("notes", &rec.notes, limits::NOTE_BYTES, false))?;
    if !is_valid_runbook_url(&rec.url) {
        return Err(ApiError::bad_request(
            "url must be an http:// or https:// URL without spaces, at most 2048 bytes",
        ));
    }
    if !matches!(rec.status.as_str(), "yellow" | "amber" | "red") {
        return Err(ApiError::bad_request("status must be yellow, amber, or red"));
    }
    // The permission is checked again under the change lock, on the level as
    // it is now: nothing is written on access revoked while the request
    // waited.
    let (_change_guard, ()) = api.change_lock_authorized(|| {
        let session = api.require_level(req, Level::Operator)?;
        require_runbook_scope(api, &session, &rec.agent_id)
    })?;
    rec.runbook_id = api.store().create_runbook(&rec)?;
    res.status = 201;
    res.set_json(&runbook_to_json(&rec));
    Ok(())
}

/// DELETE /api/runbooks/:id: delete a runbook of the tenant. Same
/// permissions as creating it: an admin for a generic runbook, an operator
/// for an agent-scoped one.
fn delete_runbook(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    let session = api.require_level(req, Level::Operator)?;
    let runbook_id = req.path_id()?;
    require_deletable_runbook(api, &session, runbook_id)?;
    // Checked again under the change lock, on the runbook and the caller's
    // level as they are now.
    let (_change_guard, ()) = api.change_lock_authorized(|| {
        let session = api.require_level(req, Level::Operator)?;
        require_deletable_runbook(api, &session, runbook_id)
    })?;
    api.store().delete_runbook(runbook_id)?;
    res.set_json(&json!({ "ok": true }));
    Ok(())
}

/// Who may create a runbook for `agent_id`: an admin for a generic one
/// (empty `agent_id`), an operator otherwise, for an agent of the tenant (404
/// when there is no such agent, 403 for another tenant's).
fn require_runbook_scope(api: &Api, session: &SessionRecord, agent_id: &str) -> Result<(), ApiError> {
    if agent_id.is_empty() {
        if session.level != Level::Admin {
            return Err(ApiError::forbidden("permission denied"));
        }
        return Ok(());
    }
    match api.store().get_agent(agent_id)? {
        None => Err(ApiError::not_found("agent not found")),
        Some(agent) if agent.tenant_id != session.tenant_id => Err(ApiError::forbidden("agent is outside your tenant")),
        Some(_) => Ok(()),
    }
}

/// Runbook `runbook_id` exists (404), is the session's tenant's (403) and
/// `session` may delete it (403): the same permission as creating it.
fn require_deletable_runbook(api: &Api, session: &SessionRecord, runbook_id: i64) -> Result<(), ApiError> {
    let Some(found) = api.store().get_runbook_by_id(runbook_id)? else {
        return Err(ApiError::not_found("runbook not found"));
    };
    if found.tenant_id != session.tenant_id {
        return Err(ApiError::forbidden("runbook is outside your tenant"));
    }
    if found.agent_id.is_empty() && session.level != Level::Admin {
        return Err(ApiError::forbidden("permission denied"));
    }
    Ok(())
}
