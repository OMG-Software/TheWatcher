//! `GET /api/groups` and `POST /api/groups`.

use serde_json::{Value, json};

use crate::json;
use crate::validation::{self, limits};

use super::Api;
use super::auth::can_manage_groups;
use super::error::{ApiError, HandlerResult};
use super::helpers::parse_json_body;
use super::render::group_to_json;
use super::request::Request;
use super::response::Response;
use super::router::Routes;

pub(super) fn register(routes: &mut Routes) {
    routes.get("/api/groups", list_groups);
    routes.post("/api/groups", create_group);
}

fn list_groups(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    let session = api.require_role(req, "viewer")?;
    let mut groups = Vec::new();
    for group in api.store().list_groups()? {
        if api.group_visible_to_session(&session, group.group_id)? {
            groups.push(group_to_json(&group));
        }
    }
    res.set_json(&Value::Array(groups));
    Ok(())
}

fn create_group(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    let session = api.require_role(req, "viewer")?;
    if !can_manage_groups(&session.role) {
        return Err(ApiError::forbidden("permission denied"));
    }
    let body = parse_json_body(req)?;
    let name: String = json::get_at(&body, "name")?;
    if name.is_empty() || name.len() > limits::NAME_BYTES {
        return Err(ApiError::bad_request("group name must be between 1 and 64 characters"));
    }
    validation::require_valid(validation::check_no_nul("name", &name))?;
    // The role is checked again under the change lock: an admin demoted while
    // this request waited creates nothing.
    let (_change_guard, ()) = api.change_lock_authorized(|| {
        if can_manage_groups(&api.require_role(req, "viewer")?.role) {
            Ok(())
        } else {
            Err(ApiError::forbidden("permission denied"))
        }
    })?;
    // One atomic insert decides: two requests for a new name cannot both succeed.
    let Some(group_id) = api.store().create_group_if_absent(&name)? else {
        return Err(ApiError::conflict("a group with this name already exists"));
    };
    res.set_json(&json!({ "group_id": group_id }));
    Ok(())
}
