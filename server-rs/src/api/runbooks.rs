//! `/api/runbooks`: list, create and delete (the runbook routes of
//! `server/api.cpp`).

use serde_json::{Value, json};

use crate::indicators;
use crate::json;
use crate::runbook::is_valid_runbook_url;
use crate::store::{RunbookRecord, SessionRecord};
use crate::validation::{self, limits};

use super::Api;
use super::auth::{is_global_role, normalize_role};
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

/// GET /api/runbooks: list runbooks visible to the session (viewer+).
fn list_runbooks(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    let session = api.require_role(req, "viewer")?;
    let mut out = Vec::new();
    for runbook in api.store().list_runbooks()? {
        // SEC-11: generic runbooks (no agent_id) are shared knowledge;
        // agent-specific ones are only visible to sessions that can
        // already see that agent.
        if runbook.agent_id.is_empty()
            || is_global_role(&session.role)
            || api.can_access_agent(&session, &runbook.agent_id)?
        {
            out.push(runbook_to_json(&runbook));
        }
    }
    res.set_json(&Value::Array(out));
    Ok(())
}

/// POST /api/runbooks: create a runbook link. A global runbook (no
/// agent_id) needs a global admin; one scoped to an agent needs an operator
/// who can access that agent.
fn create_runbook(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    let session = api.require_role(req, "operator")?;
    let body = parse_json_body(req)?;
    // SEC-11: an optional agent_id scopes the runbook to one agent;
    // it is only shown to sessions that can see that agent.
    let agent_id: String = json::value(&body, "agent_id", String::new())?;
    // Refused before any lookup, as every other agent id in a body is: the
    // store cannot be asked for an id with a NUL byte (PostgreSQL cannot bind
    // it). Its length is left to the lookup, which finds no agent (404), as
    // in the C++ server.
    validation::require_valid(validation::check_no_nul("agent_id", &agent_id))?;
    require_runbook_scope(api, &session, &agent_id)?;
    let mut rec = RunbookRecord {
        agent_id,
        indicator: indicators::canonical(&json::value(&body, "indicator", "*".to_string())?),
        status: json::get_at(&body, "status")?,
        url: json::get_at(&body, "url")?,
        notes: json::value(&body, "notes", String::new())?,
        created_by: session.username.clone(),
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
    // The permission is checked again under the change lock, on the role and
    // groups as they are now: nothing is written on access revoked while the
    // request waited.
    let (_change_guard, ()) = api.change_lock_authorized(|| {
        let session = api.require_role(req, "operator")?;
        require_runbook_scope(api, &session, &rec.agent_id)
    })?;
    rec.runbook_id = api.store().create_runbook(&rec)?;
    res.status = 201;
    res.set_json(&runbook_to_json(&rec));
    Ok(())
}

/// DELETE /api/runbooks/:id: delete a runbook. Same permissions as creating
/// it: global admin for a global runbook, an operator with access to the
/// agent for an agent-scoped one.
fn delete_runbook(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    let session = api.require_role(req, "operator")?;
    let runbook_id = req.path_id()?;
    require_deletable_runbook(api, &session, runbook_id)?;
    // Checked again under the change lock, on the runbook and the caller's
    // role and groups as they are now.
    let (_change_guard, ()) = api.change_lock_authorized(|| {
        let session = api.require_role(req, "operator")?;
        require_deletable_runbook(api, &session, runbook_id)
    })?;
    api.store().delete_runbook(runbook_id)?;
    res.set_json(&json!({ "ok": true }));
    Ok(())
}

/// Who may create a runbook for `agent_id`: a global admin for a global one
/// (empty `agent_id`), an operator with access to the agent otherwise (404
/// when there is no such agent).
fn require_runbook_scope(api: &Api, session: &SessionRecord, agent_id: &str) -> Result<(), ApiError> {
    if agent_id.is_empty() {
        if normalize_role(&session.role) != "global_admin" {
            return Err(ApiError::forbidden("permission denied"));
        }
        return Ok(());
    }
    if api.store().get_agent(agent_id)?.is_none() {
        return Err(ApiError::not_found("agent not found"));
    }
    if !api.can_access_agent(session, agent_id)? {
        return Err(ApiError::forbidden("agent is outside the user's groups"));
    }
    Ok(())
}

/// Runbook `runbook_id` exists (404) and `session` may delete it (403): the
/// same permission as creating it.
fn require_deletable_runbook(api: &Api, session: &SessionRecord, runbook_id: i64) -> Result<(), ApiError> {
    let Some(found) = api
        .store()
        .list_runbooks()?
        .into_iter()
        .find(|runbook| runbook.runbook_id == runbook_id)
    else {
        return Err(ApiError::not_found("runbook not found"));
    };
    let allowed = if found.agent_id.is_empty() {
        normalize_role(&session.role) == "global_admin"
    } else {
        api.can_access_agent(session, &found.agent_id)?
    };
    if !allowed {
        return Err(ApiError::forbidden("permission denied"));
    }
    Ok(())
}
