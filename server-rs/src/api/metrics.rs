//! `GET /api/metrics`, `GET /api/metrics/:id` and `GET /api/uptime/:id` (port
//! of those routes in `server/api.cpp`), and `GET /api/metrics/:id/series`.

use serde_json::{Value, json};
use thewatcher::metrics::SystemMetrics;
use thewatcher::proto;

use crate::access::Level;
use crate::json::float;
use crate::metric_series::{HistoryBuilder, Plan, Point, Series};
use crate::validation::{self, limits};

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
    routes.get("/api/metrics/:id/series", metric_series);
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

/// Reads the `?name=` query value as a Unix millisecond timestamp; a missing
/// one yields `fallback`.
fn query_timestamp(req: &Request, name: &str, fallback: i64) -> Result<i64, ApiError> {
    if !req.has_param(name) {
        return Ok(fallback);
    }
    validation::parse_non_negative_int64(req.param(name))
        .filter(|value| *value <= limits::MAX_TIMESTAMP_MS)
        .ok_or_else(|| ApiError::bad_request(format!("{name} must be a Unix timestamp in milliseconds")))
}

/// Three decimals are more than any reading is good for, and keep the reply short.
fn rounded(value: f64) -> Value {
    float((value * 1000.0).round() / 1000.0)
}

fn series_to_json(series: &Series) -> Value {
    let column = |pick: fn(&Point) -> f64| -> Vec<Value> {
        series
            .points
            .iter()
            .map(|point| point.as_ref().map_or(Value::Null, |point| rounded(pick(point))))
            .collect()
    };
    json!({
        "measure": series.measure.as_str(),
        "item": series.item,
        "unit": series.measure.unit(),
        "avg": column(|point| point.avg),
        "min": column(|point| point.min),
        "max": column(|point| point.max),
        "summary": {
            "avg": rounded(series.summary.avg),
            "min": rounded(series.summary.min),
            "max": rounded(series.summary.max),
            "p95": rounded(series.summary.p95),
            "last": rounded(series.summary.last),
        },
    })
}

/// GET /api/metrics/:id/series?since=MS&until=MS&points=N: the history of
/// everything monitored on one agent, reduced to at most `points` points
/// per series. The window defaults to the last 24 hours.
fn metric_series(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    let id = req.path_param("id");
    api.require_agent_access(req, Level::Viewer, id)?;
    let until = query_timestamp(req, "until", now_ms())?;
    let since = query_timestamp(req, "since", (until - 86_400_000).max(0))?;
    if since >= until {
        return Err(ApiError::bad_request("since must be before until"));
    }
    if until - since > limits::MAX_SERIES_WINDOW_MS {
        return Err(ApiError::bad_request("the window must be 366 days or shorter"));
    }
    let points = query_limit(req, "points", limits::DEFAULT_SERIES_POINTS, limits::MAX_SERIES_POINTS)?;
    let Some(agent) = api.store().get_agent(id)? else {
        return Err(ApiError::not_found("agent not found"));
    };

    let plan = Plan::new(since, until, points, agent.collection_interval);
    // A watched process has a status from the first snapshot it was looked for in.
    let watched_since = api
        .store()
        .first_status_per_indicator(id)?
        .into_iter()
        .filter_map(|(indicator, since)| Some((indicator.strip_prefix("process:")?.to_string(), since)))
        .collect();
    let mut builder = HistoryBuilder::new(&agent.collector_config, plan, watched_since);
    for (from, to) in plan.reads() {
        for row in api.store().sample_metrics(id, from, to, plan.sample_ms)? {
            // A row that cannot be decoded is a gap, not an error.
            if let Ok(metrics) = proto::unpack::<SystemMetrics>(&row.metrics_cbor) {
                builder.add(row.timestamp_ms, &metrics);
            }
        }
    }
    let history = builder.finish();
    log::trace!(
        "GET /api/metrics/{id}/series used {} snapshot(s) for {} series",
        history.samples,
        history.series.len()
    );
    res.set_json(&json!({
        "agent_id": id,
        "since": since,
        "until": until,
        "bucket_ms": plan.bucket_ms,
        "sample_ms": plan.sample_ms,
        "collection_interval": agent.collection_interval,
        "samples": history.samples,
        "first_sample": history.first_ms,
        "last_sample": history.last_ms,
        "times": history.times,
        "series": history.series.iter().map(series_to_json).collect::<Vec<Value>>(),
    }));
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
