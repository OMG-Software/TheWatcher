//! `/api/enrollment-token`: the enrollment token of the tenant the session
//! acts in (ADR-0021). A new agent enrolls with it and joins that tenant.
//!
//! Only admins read or replace it: the tenant's own, and global admins acting
//! in the tenant (the tenant header). Every API answer is `Cache-Control:
//! no-store`, these included. Replacing it is a change of who may enroll, so
//! it holds the change lock; its audit line never holds a token. Agents
//! already approved are not affected: an approved agent is answered by its
//! approved key whatever token it sends.

use serde_json::json;

use crate::access::Level;
use crate::store::EnrollmentToken;

use super::Api;
use super::error::{ApiError, HandlerResult};
use super::helpers::now_ms;
use super::request::Request;
use super::response::Response;
use super::router::Routes;

pub(super) fn register(routes: &mut Routes) {
    routes.get("/api/enrollment-token", get_enrollment_token);
    routes.post("/api/enrollment-token", regenerate_enrollment_token);
}

fn token_json(res: &mut Response, token: &EnrollmentToken) -> HandlerResult {
    res.set_json(&json!({ "token": token.token, "created_at": token.created_at }));
    Ok(())
}

/// GET /api/enrollment-token: the acting tenant's token and when it was made.
fn get_enrollment_token(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    let session = api.require_level(req, Level::Admin)?;
    let token = api
        .store()
        .get_enrollment_token(session.tenant_id)?
        .ok_or_else(|| ApiError::not_found("tenant not found"))?;
    token_json(res, &token)
}

/// POST /api/enrollment-token: replaces the acting tenant's token at once.
/// The old token enrolls no new agent from now on.
fn regenerate_enrollment_token(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    api.require_level(req, Level::Admin)?;
    let (_change_guard, session) = api.change_lock_authorized(|| api.require_level(req, Level::Admin))?;
    let token = api
        .store()
        .replace_enrollment_token(session.tenant_id, now_ms())?
        .ok_or_else(|| ApiError::not_found("tenant not found"))?;
    log::info!("Replaced the enrollment token of tenant_id={}", session.tenant_id);
    api.audit_as(
        &session,
        "enrollment_token_regenerate",
        "success",
        &api.client_ip(req),
        &format!("tenant_id={}", session.tenant_id),
    );
    token_json(res, &token)
}
