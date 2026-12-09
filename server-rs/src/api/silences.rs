//! `/api/silences` and `GET /api/indicators` (the silence routes of
//! `server/api.cpp`).

use serde_json::{Value, json};

use crate::indicators;
use crate::json;
use crate::store::{SessionRecord, SilenceRecord};
use crate::validation::{self, limits};

use super::Api;
use super::auth::is_global_role;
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

/// GET /api/silences: list active and future silence rules (viewer+).
fn list_silences(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    let session = api.require_role(req, "viewer")?;
    let mut out = Vec::new();
    for silence in api.store().list_silences()? {
        if is_global_role(&session.role)
            || (silence.agent_id != "*" && api.can_access_agent(&session, &silence.agent_id)?)
        {
            out.push(silence_to_json(&silence));
        }
    }
    res.set_json(&Value::Array(out));
    Ok(())
}

/// GET /api/indicators: the indicator kinds alerts are raised on (viewer+).
/// A silence or runbook for a kind ("disk") also covers its per-item
/// indicators ("disk:/"); the dashboard builds its pickers from this list.
fn list_indicators(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    api.require_role(req, "viewer")?;
    let kinds: Vec<Value> = indicators::KINDS
        .iter()
        .map(|kind| json!({ "name": kind.name, "label": kind.label, "qualifier": kind.qualifier }))
        .collect();
    res.set_json(&Value::Array(kinds));
    Ok(())
}

/// POST /api/silences: create a silence rule (operator+).
fn create_silence(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    let session = api.require_role(req, "operator")?;
    let body = parse_json_body(req)?;
    let mut rec = SilenceRecord {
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
    // The scope is checked again under the change lock, on the caller's role
    // and groups and the agent as they are now: nothing is written on access
    // revoked while the request waited.
    let (_change_guard, session) = api.change_lock_authorized(|| {
        let session = api.require_role(req, "operator")?;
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
    rec.created_by = session.username.clone();
    let silence_id = api.store().create_silence(&rec)?;
    log::info!(
        // Quoted: these are the client's text and may hold spaces.
        "Created silence silence_id={silence_id} agent_id={:?} indicator={:?} by={:?}",
        rec.agent_id,
        rec.indicator,
        session.username
    );
    res.set_json(&json!({ "silence_id": silence_id }));
    Ok(())
}

/// DELETE /api/silences/:id: remove a silence rule (operator+).
fn delete_silence(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    let session = api.require_role(req, "operator")?;
    let silence_id = req.path_id()?;
    require_deletable_silence(api, &session, silence_id)?;
    // Checked again under the change lock, on the silence and the caller's
    // role and groups as they are now.
    let (_change_guard, ()) = api.change_lock_authorized(|| {
        let session = api.require_role(req, "operator")?;
        require_deletable_silence(api, &session, silence_id)
    })?;
    api.store().delete_silence(silence_id)?;
    res.set_json(&json!({ "ok": true }));
    Ok(())
}

/// A group user may only manage silences of agents in its groups, never a
/// `*` silence that covers every agent.
fn require_silence_scope(api: &Api, session: &SessionRecord, agent_id: &str) -> Result<(), ApiError> {
    if !is_global_role(&session.role) && (agent_id == "*" || !api.can_access_agent(session, agent_id)?) {
        return Err(ApiError::forbidden("silence is outside the user's groups"));
    }
    Ok(())
}

/// Silence `silence_id` exists (404) and is within `session`'s scope (403).
fn require_deletable_silence(api: &Api, session: &SessionRecord, silence_id: i64) -> Result<(), ApiError> {
    let Some(found) = api
        .store()
        .list_silences()?
        .into_iter()
        .find(|silence| silence.silence_id == silence_id)
    else {
        return Err(ApiError::not_found("silence not found"));
    };
    require_silence_scope(api, session, &found.agent_id)
}
