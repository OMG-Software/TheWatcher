//! `/api/alerts`: list, acknowledge, bulk acknowledge, bulk archive and
//! archive (the alert routes of `server/api.cpp`).

use std::sync::MutexGuard;

use serde_json::{Value, json};

use crate::json;
use crate::store::{AlertCursor, AlertQuery, SessionRecord};
use crate::validation::{self, limits};

use super::Api;
use super::auth::is_global_role;
use super::error::{ApiError, HandlerResult};
use super::helpers::{is_json_content_type, now_ms, query_limit, truncate_utf8};
use super::render::alert_to_json;
use super::request::Request;
use super::response::Response;
use super::router::Routes;

const JSON_CONTENT_TYPE_MESSAGE: &str = "Content-Type must be application/json";

pub(super) fn register(routes: &mut Routes) {
    routes.get("/api/alerts", |api, req, res| list_alerts(api, req, res, false));
    routes.get("/api/alerts/unacknowledged", |api, req, res| {
        list_alerts(api, req, res, true)
    });
    routes.post("/api/alerts/:id/ack", acknowledge_alert);
    routes.post("/api/alerts/bulk-ack", bulk_acknowledge);
    routes.post("/api/alerts/bulk-archive", bulk_archive);
    routes.delete("/api/alerts/:id", archive_alert);
}

/// GET /api/alerts and /api/alerts/unacknowledged. Filtering, group
/// visibility and paging happen in one store query (?limit=, then either
/// ?offset= or the keyset cursor ?before_created_at=&before_alert_id=).
fn list_alerts(api: &Api, req: &Request, res: &mut Response, unacknowledged_only: bool) -> HandlerResult {
    let session = api.require_role(req, "viewer")?;
    let mut query = AlertQuery {
        unacknowledged_only,
        include_deleted: !unacknowledged_only && req.param("include_archived") == "1",
        visible_to_user_id: visible_to(&session),
        ..AlertQuery::default()
    };
    query.limit = query_limit(req, "limit", limits::DEFAULT_PAGE_SIZE, limits::MAX_PAGE_SIZE)?;
    let has_before_time = req.has_param("before_created_at");
    let has_before_id = req.has_param("before_alert_id");
    if has_before_time != has_before_id {
        return Err(ApiError::bad_request(
            "before_created_at and before_alert_id must be given together",
        ));
    }
    if has_before_time {
        if req.has_param("offset") {
            return Err(ApiError::bad_request(
                "offset cannot be combined with before_created_at and before_alert_id",
            ));
        }
        let created_at = validation::parse_non_negative_int64(req.param("before_created_at"));
        let alert_id = validation::parse_id(req.param("before_alert_id"));
        let Some(created_at) = created_at else {
            return Err(ApiError::bad_request(
                "before_created_at must be a non-negative integer",
            ));
        };
        let Some(alert_id) = alert_id else {
            return Err(ApiError::bad_request("before_alert_id must be a positive integer"));
        };
        query.before = Some(AlertCursor { created_at, alert_id });
    }
    if req.has_param("offset") {
        let Some(offset) = validation::parse_int(req.param("offset"), 0, i32::MAX) else {
            return Err(ApiError::bad_request("offset must be a non-negative integer"));
        };
        query.offset = i64::from(offset);
    }
    let alerts: Vec<Value> = api.store().query_alerts(&query)?.iter().map(alert_to_json).collect();
    res.set_json(&Value::Array(alerts));
    Ok(())
}

/// 0 (every alert) for a global role, otherwise the user whose groups decide.
fn visible_to(session: &SessionRecord) -> i64 {
    if is_global_role(&session.role) {
        0
    } else {
        session.user_id
    }
}

/// Checks the alert a single-alert route targets. Answers 404 when it does
/// not exist, 403 when its agent is outside the user's groups (an archived
/// alert still exists, so another group's archived alert is a 403 too), and
/// 404 when it is archived and the caller may see it.
fn require_accessible_alert(api: &Api, session: &SessionRecord, alert_id: i64) -> Result<(), ApiError> {
    let Some(alert) = api.store().get_alert(alert_id)? else {
        return Err(ApiError::not_found("alert not found"));
    };
    if !api.can_access_agent(session, &alert.agent_id)? {
        return Err(ApiError::forbidden("alert is outside the user's groups"));
    }
    if alert.deleted_at != 0 {
        return Err(ApiError::not_found("alert not found"));
    }
    Ok(())
}

/// Reads the optional `note` of a body: absent is empty, anything but a string
/// is a 400. Cut on a UTF-8 boundary (issue #147).
fn read_note(body: &Value) -> Result<String, ApiError> {
    let mut note = String::new();
    if let Some(value) = body.get("note") {
        let Some(text) = value.as_str() else {
            return Err(ApiError::bad_request("note must be a string"));
        };
        note = text.to_string();
    }
    validation::require_valid(validation::check_no_nul("note", &note))?;
    truncate_utf8(&mut note, limits::NOTE_BYTES);
    Ok(note)
}

fn acknowledge_alert(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    let session = api.require_role(req, "operator")?;
    let alert_id = req.path_id()?;
    require_accessible_alert(api, &session, alert_id)?;
    let mut note = String::new();
    if !req.body.is_empty() {
        if !is_json_content_type(req) {
            return Err(ApiError::UnsupportedMediaType(JSON_CONTENT_TYPE_MESSAGE.to_string()));
        }
        let body = parse_object_lenient(&req.body)?;
        note = read_note(&body)?;
    }
    let (_change_guard, session) = lock_for_alert(api, req, alert_id)?;
    api.store()
        .acknowledge_alert(alert_id, &session.username, now_ms(), &note)?;
    res.set_json(&json!({ "ok": true }));
    Ok(())
}

/// The change lock, with the caller's role and its access to alert
/// `alert_id` checked again under it: nothing is written on access revoked
/// while the request waited. Returns the lock and the session as it is now.
fn lock_for_alert<'a>(
    api: &'a Api,
    req: &Request,
    alert_id: i64,
) -> Result<(MutexGuard<'a, ()>, SessionRecord), ApiError> {
    api.change_lock_authorized(|| {
        let session = api.require_role(req, "operator")?;
        require_accessible_alert(api, &session, alert_id)?;
        Ok(session)
    })
}

/// Parses a body that must be a JSON object; anything else, malformed or not,
/// is a 400 "invalid JSON".
fn parse_object_lenient(body: &[u8]) -> Result<Value, ApiError> {
    match json::parse(body) {
        Ok(value) if value.is_object() => Ok(value),
        _ => Err(ApiError::bad_request("invalid JSON")),
    }
}

/// Parses the {"alert_ids": [...]} body of the bulk routes and returns the
/// body and the ids it names. Malformed bodies are a 400.
fn bulk_request(req: &Request) -> Result<(Value, Vec<i64>), ApiError> {
    if req.body.is_empty() {
        return Err(ApiError::bad_request("body required"));
    }
    if !is_json_content_type(req) {
        return Err(ApiError::UnsupportedMediaType(JSON_CONTENT_TYPE_MESSAGE.to_string()));
    }
    let body = parse_object_lenient(&req.body)?;
    let Some(Value::Array(ids)) = body.get("alert_ids") else {
        return Err(ApiError::bad_request("alert_ids array required"));
    };
    validation::require_valid(validation::check_count(
        "alert_ids",
        ids.len(),
        limits::MAX_IDS_PER_REQUEST,
    ))?;
    let mut alert_ids = Vec::with_capacity(ids.len());
    for id in ids {
        if !json::is_number_integer(id) || json::get::<i64>(id)? <= 0 {
            return Err(ApiError::bad_request("alert_ids must be positive integers"));
        }
        alert_ids.push(json::get::<i64>(id)?);
    }
    Ok((body, alert_ids))
}

/// What a bulk alert request may change, read under the change lock.
struct BulkTargets {
    /// The caller's session as it is now.
    session: SessionRecord,
    /// The alerts named that exist, are not archived and are visible to it.
    alert_ids: Vec<i64>,
}

/// The change lock, with the caller's role read again under it, and the ids
/// among `alert_ids` that exist, are not archived and are visible to the
/// caller as it is now (one store query). An alert whose agent left the
/// caller's groups while the request waited is not among them.
fn lock_for_bulk<'a>(
    api: &'a Api,
    req: &Request,
    alert_ids: Vec<i64>,
) -> Result<(MutexGuard<'a, ()>, BulkTargets), ApiError> {
    api.change_lock_authorized(|| {
        let session = api.require_role(req, "operator")?;
        if alert_ids.is_empty() {
            return Ok(BulkTargets {
                session,
                alert_ids: Vec::new(),
            });
        }
        let query = AlertQuery {
            visible_to_user_id: visible_to(&session),
            alert_ids,
            ..AlertQuery::default()
        };
        let allowed = api
            .store()
            .query_alerts(&query)?
            .iter()
            .map(|alert| alert.alert_id)
            .collect();
        Ok(BulkTargets {
            session,
            alert_ids: allowed,
        })
    })
}

fn bulk_acknowledge(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    api.require_role(req, "operator")?;
    let (body, alert_ids) = bulk_request(req)?;
    let note = read_note(&body)?;
    let (_change_guard, targets) = lock_for_bulk(api, req, alert_ids)?;
    api.store()
        .bulk_acknowledge_alerts(&targets.alert_ids, &targets.session.username, now_ms(), &note)?;
    res.set_json(&json!({ "ok": true, "count": targets.alert_ids.len() }));
    Ok(())
}

fn bulk_archive(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    api.require_role(req, "operator")?;
    let (_, alert_ids) = bulk_request(req)?;
    let (_change_guard, targets) = lock_for_bulk(api, req, alert_ids)?;
    api.store().bulk_soft_delete_alerts(&targets.alert_ids, now_ms())?;
    res.set_json(&json!({ "ok": true, "count": targets.alert_ids.len() }));
    Ok(())
}

fn archive_alert(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    let session = api.require_role(req, "operator")?;
    let alert_id = req.path_id()?;
    require_accessible_alert(api, &session, alert_id)?;
    let (_change_guard, _) = lock_for_alert(api, req, alert_id)?;
    api.store().soft_delete_alert(alert_id, now_ms())?;
    res.set_json(&json!({ "ok": true }));
    Ok(())
}
