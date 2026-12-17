//! A tenant's settings, its report and the server's retention (ADR-0018):
//! `GET` and `PUT /api/settings` and `POST /api/reports/send` act in the
//! tenant the request acts in; `GET` and `PUT /api/control/settings` hold the
//! retention periods, which cover the whole server.

use serde_json::{Map, Value, json};

use crate::access::Level;
use crate::json;
use crate::notification_worker::{deliver_notification, is_success_status};
use crate::report_generator::{build_report_json, build_report_notification, load_report_schedule};
use crate::store::{SessionRecord, Store};
use crate::validation::{self, limits};
use crate::webhook::{mask_webhook_url, parse_webhook_url};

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
    routes.get("/api/control/settings", get_control_settings);
    routes.put("/api/control/settings", put_control_settings);
}

/// A tenant's integer settings: key (request and store), default, and the
/// range a request may set.
const TENANT_TIMEOUTS: [(&str, i32, i64, i64); 2] = [
    ("offline_after_seconds", 60, 10, 86400),
    ("escalation_timeout_seconds", 3600, 60, 604_800),
];

/// The server's retention periods in days: key (request and store), default,
/// and the range a request may set. `retention.rs` reads them.
const RETENTION_SETTINGS: [(&str, i32, i64, i64); 4] = [
    ("metrics_retention_days", 30, 1, 365),
    ("status_history_retention_days", 90, 1, 3650),
    ("alerts_retention_days", 90, 1, 3650),
    ("log_matches_retention_days", 30, 1, 3650),
];

/// The tenant's settings are its operators' and admins', and those of global
/// operators and admins working in it (ADR-0018). Returns the session and
/// whether it is an admin, who alone sees webhook URLs unmasked and changes
/// them.
fn require_tenant_role(api: &Api, req: &Request) -> Result<(SessionRecord, bool), ApiError> {
    let session = api.require_level(req, Level::Operator)?;
    let admin = session.level == Level::Admin;
    Ok((session, admin))
}

/// Reads a stored integer tenant setting; a missing or corrupt value yields
/// `fallback`.
fn tenant_setting_int(store: &dyn Store, tenant_id: i64, key: &str, fallback: i32) -> Result<i32, ApiError> {
    let text = store.get_tenant_setting(tenant_id, key, "")?;
    Ok(validation::parse_int(&text, i32::MIN, i32::MAX).unwrap_or(fallback))
}

/// GET /api/settings: the acting tenant's settings (its operators and admins).
fn get_settings(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    let (session, admin) = require_tenant_role(api, req)?;
    let tenant_id = session.tenant_id;
    let store = api.store();
    let mut out = Map::new();
    for (field, setting) in WEBHOOK_SETTINGS {
        let url = store.get_tenant_setting(tenant_id, setting, "")?;
        // Operators see the URLs masked, and the client is told so.
        out.insert(field.into(), json!(if admin { url } else { mask_webhook_url(&url) }));
    }
    // A corrupt stored value falls back to the default instead of failing the page.
    for (key, fallback, _, _) in TENANT_TIMEOUTS {
        out.insert(key.into(), json!(tenant_setting_int(store, tenant_id, key, fallback)?));
    }
    out.insert(
        "reports_enabled".into(),
        json!(store.get_tenant_setting(tenant_id, "reports.enabled", "false")? == "true"),
    );
    // Effective values: a malformed stored value reads as its default.
    let report_schedule = load_report_schedule(store, tenant_id)?;
    out.insert(
        "reports_schedule".into(),
        json!(if report_schedule.weekly { "weekly" } else { "daily" }),
    );
    out.insert("reports_hour".into(), json!(report_schedule.hour));
    out.insert("reports_day_of_week".into(), json!(report_schedule.day_of_week));
    out.insert("webhooks_masked".into(), json!(!admin));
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

/// PUT /api/settings: changes the acting tenant's settings (its operators and
/// admins; webhook URLs: its admins only).
fn put_settings(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    require_tenant_role(api, req)?;
    let body = parse_json_body(req)?;
    // Everything below runs under the change lock, with the role read again
    // under it: a caller demoted while it waited changes nothing, and an
    // admin who has become an operator cannot change a webhook URL.
    let (_change_guard, (session, admin)) = api.change_lock_authorized(|| require_tenant_role(api, req))?;
    let tenant_id = session.tenant_id;
    let store = api.store();
    // Retention covers the whole server: it is Control Panel's.
    for (key, _, _, _) in RETENTION_SETTINGS {
        if json::contains(&body, key) {
            return Err(ApiError::bad_request(format!(
                "{key} is a server setting: change it with PUT /api/control/settings"
            )));
        }
    }
    // Every field is read and checked before anything is written, and the
    // writes are applied together in one transaction at the end, so a request
    // that fails anywhere (a bad field, a store error) changes no setting.
    let mut writes: Vec<(&str, String)> = Vec::new();
    // Webhook URLs. The masked form (what GET shows operators) and an
    // omitted field mean "unchanged", so the placeholder is never saved over
    // a real URL. An admin may send a new URL; for anyone else every other
    // value is a 403 and is never compared with the stored URL, so the
    // answer cannot be used to guess the secret. Checked before anything is
    // written.
    let mut webhook_writes: Vec<(&str, String)> = Vec::new();
    for (field, setting) in WEBHOOK_SETTINGS {
        if !json::contains(&body, field) {
            continue;
        }
        let value: String = json::get_at(&body, field)?;
        let stored = store.get_tenant_setting(tenant_id, setting, "")?;
        if value == mask_webhook_url(&stored) {
            continue;
        }
        if !admin {
            return Err(ApiError::forbidden("only an admin can change webhook URLs"));
        }
        if value != stored {
            webhook_writes.push((setting, value));
        }
    }
    for (setting, value) in &webhook_writes {
        // Issue #147: a truncated URL is a different URL, so an oversize one
        // is rejected.
        validation::require_valid(validation::check_text("webhook URL", value, limits::URL_BYTES, false))?;
        // A URL the server would never send to is refused when it is saved
        // (ADR-0015, ADR-0024); sending checks it again, with the addresses
        // its name resolves to. Empty turns the webhook off.
        if !value.is_empty() && parse_webhook_url(value).is_none() {
            let field = WEBHOOK_SETTINGS
                .iter()
                .find(|(_, key)| key == setting)
                .map_or(*setting, |(field, _)| *field);
            return Err(ApiError::bad_request(format!(
                "{field} must be a plain http:// URL whose host is not a loopback, private or other internal address"
            )));
        }
    }
    // Read strictly: a fraction is a 400 and a value past 32 bits is out of
    // range, never converted into the range. Out of range is a 400 naming
    // the range.
    for (key, _, min, max) in TENANT_TIMEOUTS {
        if let Some(value) = bounded_setting(&body, key, min, max)? {
            writes.push((key, value));
        }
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
        if !store.set_tenant_settings(tenant_id, &settings)? {
            return Err(ApiError::not_found("tenant not found"));
        }
        // The keys only: a webhook URL usually holds its endpoint's secret.
        let keys: Vec<&str> = writes.iter().map(|(key, _)| *key).collect();
        api.audit_as(
            &session,
            "settings_update",
            "success",
            &api.client_ip(req),
            &keys.join(","),
        );
    }
    res.set_json(&json!({ "ok": true }));
    Ok(())
}

/// POST /api/reports/send: generates the acting tenant's fleet digest and
/// sends it to its report webhook at once (its operators and admins). A
/// suspended tenant gets no digest, scheduled or not: 409.
fn send_report(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    let (session, _) = require_tenant_role(api, req)?;
    let tenant_id = session.tenant_id;
    // Only a global admin can act in a suspended tenant; its own users are
    // signed out. A tenant deleted meanwhile counts as suspended.
    if api.store().tenant_suspended(tenant_id)?.unwrap_or(true) {
        return Err(ApiError::conflict("the tenant is suspended; no report is sent"));
    }
    let timestamp = now_ms();
    let payload = build_report_json(api.store(), tenant_id, timestamp)?;
    // Runs on this API request thread, not the data plane, so it can wait
    // for the endpoint. Only a 2xx response counts as sent.
    let notification = build_report_notification(api.store(), tenant_id, timestamp)?;
    let sent = notification.is_some_and(|notification| is_success_status(deliver_notification(&notification)));
    res.set_json(&json!({ "sent": sent, "report": payload }));
    Ok(())
}

/// GET /api/control/settings: the server's retention periods (global admins,
/// in Control Panel).
fn get_control_settings(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    api.require_global_level(req, Level::Admin)?;
    let store = api.store();
    let mut out = Map::new();
    // A corrupt stored value falls back to the default instead of failing the page.
    for (key, fallback, _, _) in RETENTION_SETTINGS {
        out.insert(key.into(), json!(setting_int(store, key, fallback)?));
    }
    res.set_json(&Value::Object(out));
    Ok(())
}

/// PUT /api/control/settings: changes the server's retention periods (global
/// admins). Every field is checked before any is written, and all are
/// written in one transaction.
fn put_control_settings(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    api.require_global_level(req, Level::Admin)?;
    let body = parse_json_body(req)?;
    let (_change_guard, session) = api.change_lock_authorized(|| api.require_global_level(req, Level::Admin))?;
    let mut writes: Vec<(&str, String)> = Vec::new();
    for (key, _, min, max) in RETENTION_SETTINGS {
        if let Some(value) = bounded_setting(&body, key, min, max)? {
            writes.push((key, value));
        }
    }
    if !writes.is_empty() {
        let settings: Vec<(&str, &str)> = writes.iter().map(|(key, value)| (*key, value.as_str())).collect();
        api.store().set_settings(&settings)?;
        let keys: Vec<&str> = writes.iter().map(|(key, _)| *key).collect();
        api.audit_as(
            &session,
            "server_settings_update",
            "success",
            &api.client_ip(req),
            &keys.join(","),
        );
    }
    res.set_json(&json!({ "ok": true }));
    Ok(())
}
