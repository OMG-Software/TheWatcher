//! `/api/groups`: the session tenant's three groups and their members
//! (ADR-0019). Groups are made with their tenant and are never created,
//! renamed or deleted; an admin changes who is in them.

use serde_json::{Value, json};

use crate::access::Level;
use crate::json;
use crate::store::SessionRecord;
use crate::validation;

use super::Api;
use super::auth::check_refusal;
use super::error::{ApiError, HandlerResult};
use super::helpers::{json_integer, parse_json_body};
use super::render::group_to_json;
use super::request::Request;
use super::response::Response;
use super::router::Routes;

pub(super) fn register(routes: &mut Routes) {
    routes.get("/api/groups", list_groups);
    routes.post("/api/groups/:id/members", add_member);
    routes.delete("/api/groups/:id/members/:user_id", remove_member);
}

/// GET /api/groups: the tenant's groups, viewer first. A group's members are
/// the users whose `group_ids` hold it (`GET /api/users`).
fn list_groups(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    let session = api.require_level(req, Level::Viewer)?;
    let groups: Vec<Value> = api
        .store()
        .list_groups(session.tenant_id)?
        .iter()
        .map(group_to_json)
        .collect();
    res.set_json(&Value::Array(groups));
    Ok(())
}

/// POST /api/groups/:id/members `{"user_id": N}`: puts a user of the tenant in
/// the group. Adding a member already in it succeeds and changes nothing.
fn add_member(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    api.require_level(req, Level::Admin)?;
    let group_id = req.path_id()?;
    let body = parse_json_body(req)?;
    // A whole number only: a lax conversion would turn 5.9 into user 5.
    let user_id = json_integer(json::at(&body, "user_id")?, "user_id")?;
    if user_id <= 0 {
        return Err(ApiError::bad_request("user_id must be a positive integer"));
    }
    membership_change(api, req, res, "group_member_add", group_id, user_id, |session| {
        Ok(api.store().add_group_member(session.tenant_id, group_id, user_id)?)
    })
}

/// DELETE /api/groups/:id/members/:user_id: takes a user out of the group.
/// A user whose last group this was is put in viewer; viewer itself cannot be
/// taken from a user who has no other group, the tenant's last admin cannot
/// leave admin, and the built-in admin never does (409 for each).
fn remove_member(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    api.require_level(req, Level::Admin)?;
    let group_id = req.path_id()?;
    let user_id = validation::parse_id(req.path_param("user_id"))
        .ok_or_else(|| ApiError::bad_request("user_id must be a positive integer"))?;
    membership_change(api, req, res, "group_member_remove", group_id, user_id, |session| {
        Ok(api.store().remove_group_member(session.tenant_id, group_id, user_id)?)
    })
}

/// The shape both membership routes share. A change of groups is a change of
/// access, so it holds the change lock, and the admin's own level is read
/// again under it: an admin taken out of the admin group while this request
/// waited changes nothing. The store checks that the group and the user are
/// the tenant's, in the transaction that writes. Sessions need no revocation:
/// a session's level is read with it on every request.
fn membership_change(
    api: &Api,
    req: &Request,
    res: &mut Response,
    audit_event: &str,
    group_id: i64,
    user_id: i64,
    operation: impl FnOnce(&SessionRecord) -> Result<i32, ApiError>,
) -> HandlerResult {
    let (result, session) = {
        let (_change_guard, session) = api.change_lock_authorized(|| api.require_level(req, Level::Admin))?;
        (operation(&session)?, session)
    };
    check_refusal(result)?;
    if result == 0 {
        return Err(ApiError::not_found("group or user not found"));
    }
    log::info!(
        "{audit_event} group_id={group_id} user_id={user_id} by={}",
        session.login
    );
    api.audit(
        audit_event,
        "success",
        &session.login,
        &api.client_ip(req),
        &format!("group_id={group_id} user_id={user_id}"),
    );
    res.set_json(&json!({ "ok": true }));
    Ok(())
}
