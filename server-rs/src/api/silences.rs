//! `/api/silences` and `GET /api/indicators` (the silence routes of
//! `server/api.cpp`).

use serde_json::{Value, json};

use crate::access::Level;
use crate::indicators;
use crate::json;
use crate::store::{SessionRecord, SilenceRecord};
use crate::validation::{self, limits};

use super::Api;
use super::error::{ApiError, HandlerResult};
use super::helpers::{check_timestamp, json_integer, now_ms, parse_json_body};
use super::render::silence_to_json;
use super::request::Request;
use super::response::Response;
use super::router::Routes;

pub(super) fn register(routes: &mut Routes) {
    routes.get("/api/silences", list_silences);
    routes.get("/api/indicators", list_indicators);
    routes.post("/api/silences", create_silence);
    routes.delete("/api/silences/:id", delete_silence);
}

/// GET /api/silences: the tenant's active and future silence rules (viewer+).
fn list_silences(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    let session = api.require_level(req, Level::Viewer)?;
    let out: Vec<Value> = api
        .store()
        .list_silences(session.tenant_id)?
        .iter()
        .map(silence_to_json)
        .collect();
    res.set_json(&Value::Array(out));
    Ok(())
}

/// GET /api/indicators: the indicator kinds alerts are raised on (viewer+).
/// A silence or runbook for a kind ("disk") also covers its per-item
/// indicators ("disk:/"); the dashboard builds its pickers from this list.
fn list_indicators(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    api.require_level(req, Level::Viewer)?;
    let kinds: Vec<Value> = indicators::KINDS
        .iter()
        .map(|kind| json!({ "name": kind.name, "label": kind.label, "qualifier": kind.qualifier }))
        .collect();
    res.set_json(&Value::Array(kinds));
    Ok(())
}

/// POST /api/silences: create a silence rule (operator+) for an agent of the
/// tenant, or `*` for all of them.
fn create_silence(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    let session = api.require_level(req, Level::Operator)?;
    let body = parse_json_body(req)?;
    let mut rec = SilenceRecord {
        tenant_id: session.tenant_id,
        agent_id: json::value(&body, "agent_id", "*".to_string())?,
        // Store the engine's spelling so the rule matches real alerts.
        indicator: indicators::canonical(&json::value(&body, "indicator", "*".to_string())?),
        ..SilenceRecord::default()
    };
    if rec.indicator.is_empty() || rec.indicator.len() > 256 {
        return Err(ApiError::bad_request("indicator must be 1 to 256 characters"));
    }
    rec.reason = json::value(&body, "reason", String::new())?;
    // The id is checked before the scope lookup uses it: PostgreSQL cannot
    // look up an id with a NUL byte, and every caller gets the same 400.
    validation::require_valid(validation::check_text(
        "agent_id",
        &rec.agent_id,
        limits::AGENT_ID_BYTES,
        false,
    ))?;
    require_silence_scope(api, &session, &rec.agent_id)?;
    api.check_body_agent(&rec.agent_id, true)?;
    validation::require_valid(validation::check_text(
        "reason",
        &rec.reason,
        limits::REASON_BYTES,
        false,
    ))?;
    validation::require_valid(validation::check_text(
        "indicator",
        &rec.indicator,
        limits::INDICATOR_BYTES,
        true,
    ))?;
    rec.until_ms = json_integer(json::at(&body, "until_ms")?, "until_ms")?;
    validation::require_valid(check_timestamp("until_ms", rec.until_ms))?;
    rec.created_at = now_ms();
    if rec.until_ms <= rec.created_at {
        return Err(ApiError::bad_request("until_ms must be in the future"));
    }
    // The scope is checked again under the change lock, on the caller's
    // level and the agent as they are now: nothing is written on access
    // revoked while the request waited.
    let (_change_guard, session) = api.change_lock_authorized(|| {
        let session = api.require_level(req, Level::Operator)?;
        require_silence_scope(api, &session, &rec.agent_id)?;
        api.check_body_agent(&rec.agent_id, true)?;
        Ok(session)
    })?;
    // The end is checked again against the time the silence is stored: one
    // that ended while the request waited for the lock is refused, not
    // stored already over.
    rec.created_at = now_ms();
    if rec.until_ms <= rec.created_at {
        return Err(ApiError::bad_request("until_ms must be in the future"));
    }
    rec.created_by = session.login.clone();
    let silence_id = api.store().create_silence(&rec)?;
    log::info!(
        // Quoted: these are the client's text and may hold spaces.
        "Created silence silence_id={silence_id} agent_id={:?} indicator={:?} by={:?}",
        rec.agent_id,
        rec.indicator,
        session.login
    );
    res.set_json(&json!({ "silence_id": silence_id }));
    Ok(())
}

/// DELETE /api/silences/:id: remove a silence rule (operator+).
fn delete_silence(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    let session = api.require_level(req, Level::Operator)?;
    let silence_id = req.path_id()?;
    require_deletable_silence(api, &session, silence_id)?;
    // Checked again under the change lock, on the silence and the caller's
    // level as they are now.
    let (_change_guard, ()) = api.change_lock_authorized(|| {
        let session = api.require_level(req, Level::Operator)?;
        require_deletable_silence(api, &session, silence_id)
    })?;
    api.store().delete_silence(silence_id)?;
    res.set_json(&json!({ "ok": true }));
    Ok(())
}

const OUTSIDE_TENANT: &str = "silence is outside your tenant";

/// A silence names an agent of the session's tenant, or `*` for all of them.
fn require_silence_scope(api: &Api, session: &SessionRecord, agent_id: &str) -> Result<(), ApiError> {
    api.require_tenant_agent_or_wildcard(session, agent_id, OUTSIDE_TENANT)
}

/// Silence `silence_id` exists (404) and is the session's tenant's (403).
fn require_deletable_silence(api: &Api, session: &SessionRecord, silence_id: i64) -> Result<(), ApiError> {
    let Some(found) = api.store().get_silence(silence_id)? else {
        return Err(ApiError::not_found("silence not found"));
    };
    if found.tenant_id != session.tenant_id {
        return Err(ApiError::forbidden(OUTSIDE_TENANT));
    }
    Ok(())
}
