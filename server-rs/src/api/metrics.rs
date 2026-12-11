//! `GET /api/metrics`, `GET /api/metrics/:id` and `GET /api/uptime/:id` (port
//! of those routes in `server/api.cpp`).

use serde_json::{Value, json};

use crate::access::Level;
use crate::json::float;
use crate::validation::limits;

use super::Api;
use super::error::{ApiError, HandlerResult};
use super::helpers::{now_ms, query_limit};
use super::render::metrics_row_to_json;
use super::request::Request;
use super::response::Response;
use super::router::Routes;

pub(super) fn register(routes: &mut Routes) {
    routes.get("/api/metrics", latest_metrics);
    routes.get("/api/metrics/:id", metrics_history);
    routes.get("/api/uptime/:id", uptime);
}

/// GET /api/metrics: latest snapshot for every agent. A row that cannot be
/// decoded is logged and skipped so it cannot blank the dashboard.
fn latest_metrics(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    let session = api.require_level(req, Level::Viewer)?;
    let rows = api.store().latest_metrics()?;
    log::trace!("GET /api/metrics returned {} latest row(s)", rows.len());
    let mut list = Vec::new();
    for row in &rows {
        if !api.can_access_agent(&session, &row.agent_id)? {
            continue;
        }
        if let Some(item) = metrics_row_to_json(row) {
            list.push(item);
        }
    }
    res.set_json(&Value::Array(list));
    Ok(())
}

/// GET /api/metrics/:id?limit=N: history for one agent.
fn metrics_history(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    let id = req.path_param("id");
    api.require_agent_access(req, Level::Viewer, id)?;
    let limit = query_limit(req, "limit", limits::DEFAULT_HISTORY_LIMIT, limits::MAX_METRICS_LIMIT)?;
    let rows = api.store().get_metrics(id, limit)?;
    log::trace!(
        "GET /api/metrics/{id} returned {} row(s) with limit={limit}",
        rows.len()
    );
    let list: Vec<Value> = rows.iter().filter_map(metrics_row_to_json).collect();
    res.set_json(&Value::Array(list));
    Ok(())
}

/// GET /api/uptime/:id?days=N: uptime percentage for one agent.
fn uptime(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    let id = req.path_param("id");
    api.require_agent_access(req, Level::Viewer, id)?;
    let Some(agent) = api.store().get_agent(id)? else {
        return Err(ApiError::not_found("agent not found"));
    };
    let days = query_limit(req, "days", 7, limits::MAX_UPTIME_DAYS)?;
    let now = now_ms();
    let since = now - i64::from(days) * 86_400 * 1000;
    let actual = api.store().count_metrics_in_window(id, since, now)?;
    let window_ms = now - since.max(agent.first_seen);
    // A stored interval of 0 would divide by zero; fall back to the 30 s default.
    let interval_ms = i64::from(if agent.collection_interval > 0 {
        agent.collection_interval
    } else {
        30
    }) * 1000;
    let expected = if window_ms > 0 { window_ms / interval_ms } else { 0 };
    let percent = if expected > 0 {
        ((actual as f64 / expected as f64) * 100.0).min(100.0)
    } else {
        0.0
    };
    res.set_json(&json!({
        "agent_id": id,
        "days": days,
        "uptime_percent": float(percent),
        "actual_samples": actual,
        "expected_samples": expected,
    }));
    Ok(())
}
