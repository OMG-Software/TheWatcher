//! `GET /api/agents/:id/log-matches` and `GET /api/agents/:id/history` (port
//! of those routes in `server/api.cpp`).

use serde_json::{Value, json};

use crate::access::Level;
use crate::validation::limits;

use super::Api;
use super::error::HandlerResult;
use super::helpers::query_limit;
use super::render::status_history_to_json;
use super::request::Request;
use super::response::Response;
use super::router::Routes;

pub(super) fn register(routes: &mut Routes) {
    routes.get("/api/agents/:id/log-matches", log_matches);
    routes.get("/api/agents/:id/history", status_history);
}

/// GET /api/agents/:id/log-matches?limit=N
fn log_matches(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    let id = req.path_param("id");
    api.require_agent_access(req, Level::Viewer, id)?;
    let limit = query_limit(req, "limit", 200, limits::MAX_LOG_MATCH_LIMIT)?;
    let list: Vec<Value> = api
        .store()
        .list_log_matches(id, limit)?
        .iter()
        .map(|row| {
            json!({
                "match_id": row.match_id,
                "agent_id": row.agent_id,
                "indicator_name": row.indicator_name,
                "path": row.path,
                "matched_line": row.matched_line,
                "severity": row.severity,
                "created_at": row.created_at,
            })
        })
        .collect();
    res.set_json(&Value::Array(list));
    Ok(())
}

/// GET /api/agents/:id/history?limit=N: status history for one agent (viewer+).
fn status_history(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    let id = req.path_param("id");
    // SEC-11: history carries indicator transitions and alert
    // messages for one agent — enforce the same group scoping as
    // every other per-agent endpoint.
    api.require_agent_access(req, Level::Viewer, id)?;
    let limit = query_limit(req, "limit", limits::DEFAULT_HISTORY_LIMIT, limits::MAX_HISTORY_LIMIT)?;
    let list: Vec<Value> = api
        .store()
        .list_status_history(id, limit)?
        .iter()
        .map(status_history_to_json)
        .collect();
    res.set_json(&Value::Array(list));
    Ok(())
}
