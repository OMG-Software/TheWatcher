//! `GET /api/settings`, `PUT /api/settings` and `POST /api/reports/send` (the
//! settings and report routes of `server/api.cpp`).

use serde_json::{Map, Value, json};

use crate::access::Level;
use crate::json;
use crate::notification_worker::{deliver_notification, is_success_status};
use crate::report_generator::{build_report_json, build_report_notification, load_report_schedule};
use crate::validation::{self, limits};
use crate::webhook::mask_webhook_url;

use super::Api;
use super::agent_config::WEBHOOK_SETTINGS;
use super::error::{ApiError, HandlerResult};
use super::helpers::{json_integer, now_ms, parse_json_body, setting_int};
use super::request::Request;
use super::response::Response;
use super::router::Routes;

pub(super) fn register(routes: &mut Routes) {
    routes.get("/api/settings", get_settings);
    routes.put("/api/settings", put_settings);
    routes.post("/api/reports/send", send_report);
}

/// Settings are the whole server's, so only operators and admins of the
/// global tenant reach them (ADR-0018); returns whether the session is an
/// admin, who alone sees webhook URLs unmasked and changes them.
fn require_global_role(api: &Api, req: &Request) -> Result<bool, ApiError> {
    let session = api.require_level(req, Level::Operator)?;
    if !session.global {
        return Err(ApiError::forbidden("permission denied"));
    }
    Ok(session.level == Level::Admin)
}

fn get_settings(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    let admin = require_global_role(api, req)?;
    let store = api.store();
    let mut out = Map::new();
    out.insert(
        "webhook_url".into(),
        json!(store.get_setting("notifications.webhook_url", "")?),
    );
    // A corrupt stored value falls back to the default instead of failing the page.
    for (key, fallback) in [
        ("offline_after_seconds", 60),
        ("escalation_timeout_seconds", 3600),
        ("metrics_retention_days", 30),
        ("status_history_retention_days", 90),
        ("alerts_retention_days", 90),
        ("log_matches_retention_days", 30),
    ] {
        out.insert(key.into(), json!(setting_int(store, key, fallback)?));
    }
    out.insert(
        "reports_enabled".into(),
        json!(store.get_setting("reports.enabled", "false")? == "true"),
    );
    // Effective values: a malformed stored value reads as its default.
    let report_schedule = load_report_schedule(store)?;
    out.insert(
        "reports_schedule".into(),
        json!(if report_schedule.weekly { "weekly" } else { "daily" }),
    );
    out.insert("reports_hour".into(), json!(report_schedule.hour));
    out.insert("reports_day_of_week".into(), json!(report_schedule.day_of_week));
    out.insert(
        "reports_webhook_url".into(),
        json!(store.get_setting("reports.webhook_url", "")?),
    );
    // Other global roles see the URLs masked, and the client is told so.
    out.insert("webhooks_masked".into(), json!(!admin));
    if !admin {
        for (field, _) in WEBHOOK_SETTINGS {
            let url = out.get(field).and_then(Value::as_str).unwrap_or_default();
            let masked = mask_webhook_url(url);
            out.insert(field.into(), json!(masked));
        }
    }
    res.set_json(&Value::Object(out));
    Ok(())
}

/// Reads `key` as an integer within `min..=max` (400 otherwise) and returns
/// its text when the body holds it.
fn bounded_setting(body: &Value, key: &str, min: i64, max: i64) -> Result<Option<String>, ApiError> {
    if !json::contains(body, key) {
        return Ok(None);
    }
    let value = json_integer(json::at(body, key)?, key)?;
    if value < min || value > max {
        return Err(ApiError::bad_request(format!("{key} must be between {min} and {max}")));
    }
    Ok(Some(value.to_string()))
}

/// PUT /api/settings: update configurable server settings (global roles; webhook URLs: admin only).
fn put_settings(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    require_global_role(api, req)?;
    let body = parse_json_body(req)?;
    // Everything below runs under the change lock, with the role read again
    // under it: a caller demoted while it waited changes nothing, and an
    // admin who has become an operator cannot change a webhook URL.
    let (_change_guard, admin) = api.change_lock_authorized(|| require_global_role(api, req))?;
    let store = api.store();
    // Every field is read and checked before anything is written, and the
    // writes are applied together in one transaction at the end, so a request
    // that fails anywhere (a bad field, a store error) changes no setting.
    let mut writes: Vec<(&str, String)> = Vec::new();
    // Webhook URLs. The masked form (what GET shows non-admins) and an
    // omitted field mean "unchanged", so the placeholder is never saved
    // over a real URL. A global admin may send a new URL; for anyone
    // else every other value is a 403 and is never compared with the
    // stored URL, so the answer cannot be used to guess the secret.
    // Checked before anything is written.
    let mut webhook_writes: Vec<(&str, String)> = Vec::new();
    for (field, setting) in WEBHOOK_SETTINGS {
        if !json::contains(&body, field) {
            continue;
        }
        let value: String = json::get_at(&body, field)?;
        let stored = store.get_setting(setting, "")?;
        if value == mask_webhook_url(&stored) {
            continue;
        }
        if !admin {
            return Err(ApiError::forbidden("only a global admin can change webhook URLs"));
        }
        if value != stored {
            webhook_writes.push((setting, value));
        }
    }
    // Issue #147: a truncated URL is a different URL, so an oversize one
    // is rejected.
    for (_, value) in &webhook_writes {
        validation::require_valid(validation::check_text("webhook URL", value, limits::URL_BYTES, false))?;
    }
    for (key, min, max) in [
        ("offline_after_seconds", 10, 86400),
        ("escalation_timeout_seconds", 60, 604_800),
        ("metrics_retention_days", 1, 365),
    ] {
        if let Some(value) = bounded_setting(&body, key, min, max)? {
            writes.push((key, value));
        }
    }
    for key in [
        "status_history_retention_days",
        "alerts_retention_days",
        "log_matches_retention_days",
    ] {
        if !json::contains(&body, key) {
            continue;
        }
        // Read strictly: a fraction is a 400 and a value past 32 bits is out
        // of range, never converted into the range (2^32 + 1 is not 1 day).
        let value = json_integer(json::at(&body, key)?, key)?;
        if !(1..=3650).contains(&value) {
            // The C++ threw a plain runtime_error here, which is a generic 500.
            return Err(ApiError::internal(format!("{key} must be between 1 and 3650")));
        }
        writes.push((key, value.to_string()));
    }
    if json::contains(&body, "reports_enabled") {
        let enabled: bool = json::get_at(&body, "reports_enabled")?;
        writes.push(("reports.enabled", enabled.to_string()));
    }
    if json::contains(&body, "reports_schedule") {
        let schedule: String = json::get_at(&body, "reports_schedule")?;
        if schedule != "daily" && schedule != "weekly" {
            return Err(ApiError::bad_request("reports_schedule must be 'daily' or 'weekly'"));
        }
        writes.push(("reports.schedule", schedule));
    }
    if let Some(value) = bounded_setting(&body, "reports_hour", 0, 23)? {
        writes.push(("reports.hour", value));
    }
    if let Some(value) = bounded_setting(&body, "reports_day_of_week", 0, 6)? {
        writes.push(("reports.day_of_week", value));
    }
    writes.extend(webhook_writes);
    if !writes.is_empty() {
        let settings: Vec<(&str, &str)> = writes.iter().map(|(key, value)| (*key, value.as_str())).collect();
        store.set_settings(&settings)?;
    }
    res.set_json(&json!({ "ok": true }));
    Ok(())
}

/// POST /api/reports/send: immediately generate and send a fleet digest (global roles).
fn send_report(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    require_global_role(api, req)?;
    let timestamp = now_ms();
    let payload = build_report_json(api.store(), timestamp)?;
    // Runs on this API request thread, not the data plane, so it can wait
    // for the endpoint. Only a 2xx response counts as sent.
    let notification = build_report_notification(api.store(), timestamp)?;
    let sent = notification.is_some_and(|notification| is_success_status(deliver_notification(&notification)));
    res.set_json(&json!({ "sent": sent, "report": payload }));
    Ok(())
}
