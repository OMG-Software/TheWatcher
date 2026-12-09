//! `/api/users`: list, create, change role and groups, disable, enable,
//! delete and change password.

use serde_json::{Value, json};

use crate::json;
use crate::sodium;
use crate::store::{OUT_OF_SCOPE, PasswordChangeStatus, SessionRecord, UserScope};
use crate::validation::{self, limits};

use super::Api;
use super::auth::{can_administer_users, check_refusal, is_global_role, is_valid_role, normalize_role};
use super::error::{ApiError, HandlerResult};
use super::helpers::{hash_password, now_ms, parse_group_ids, parse_json_body};
use super::render::user_to_json;
use super::request::Request;
use super::response::Response;
use super::router::Routes;
use super::throttle::LoginReservation;

pub(super) fn register(routes: &mut Routes) {
    routes.get("/api/users", list_users);
    routes.post("/api/users", create_user);
    routes.put("/api/users/:id", update_user);
    routes.put("/api/users/:id/disable", disable_user);
    routes.put("/api/users/:id/enable", enable_user);
    routes.delete("/api/users/:id", delete_user);
    routes.put("/api/users/:id/password", change_password);
}

fn list_users(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    let session = api.require_role(req, "viewer")?;
    let users = api.store().list_users()?;
    let session_groups = api.store().get_user_groups(session.user_id)?;
    let mut visible_users = Vec::new();
    for user in &users {
        let user_groups = api.store().get_user_groups(user.user_id)?;
        let visible =
            is_global_role(&session.role) || user_groups.iter().any(|group_id| session_groups.contains(group_id));
        if visible || user.user_id == session.user_id {
            visible_users.push(user_to_json(user, &user_groups));
        }
    }
    res.set_json(&Value::Array(visible_users));
    Ok(())
}

fn create_user(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    let session = require_user_admin(api, req)?;
    let body = parse_json_body(req)?;
    let username: String = json::get_at(&body, "username")?;
    let password: String = json::get_at(&body, "password")?;
    let role: String = json::value(&body, "role", "group_viewer".to_string())?;
    if username.is_empty() || password.is_empty() {
        return Err(ApiError::bad_request("username and password are required"));
    }
    // check_text also refuses a NUL, which would cut the name short in C-string
    // APIs and which PostgreSQL text columns cannot hold.
    validation::require_valid(validation::check_text(
        "username",
        &username,
        limits::USERNAME_BYTES,
        false,
    ))?;
    validation::require_valid(validation::check_new_password("password", &password))?;
    if !is_valid_role(&role) {
        return Err(ApiError::bad_request("invalid role"));
    }

    let mut group_ids: Vec<i64> = Vec::new();
    if json::contains(&body, "group_ids") {
        group_ids = parse_group_ids(json::at(&body, "group_ids")?)?;
    }
    validation::require_valid(validation::check_count(
        "group_ids",
        group_ids.len(),
        limits::MAX_GROUP_IDS,
    ))?;
    // Checked here so a refused request costs no password hashing, and again
    // under the change lock below.
    check_new_user(api, &session, &username, &role, &group_ids)?;
    let password_hash = hash_password(&password)?;

    // A new user's groups give access like a change of groups does, so the
    // creation holds the change lock, and the admin's own role and groups,
    // the name and the groups are checked again under it: an admin demoted
    // or moved out of a group while the password was hashed is refused, and
    // a second request for the same name gets 409, not a store error. One
    // transaction: a failed membership write must not leave the user created
    // without the groups the request asked for.
    let user_id = {
        let (_change_guard, session) = api.change_lock_authorized(|| require_user_admin(api, req))?;
        check_new_user(api, &session, &username, &role, &group_ids)?;
        api.store()
            .create_user_with_groups(&username, &password_hash, &normalize_role(&role), &group_ids)?
    };
    log::info!(
        // Quoted: a username may hold spaces and pass for more fields.
        "Created user username={username:?} role={role} group_count={}",
        group_ids.len()
    );
    api.audit(
        "user_create",
        "success",
        &session.username,
        &api.client_ip(req),
        &username,
    );
    res.set_json(&json!({ "user_id": user_id }));
    Ok(())
}

/// What a new user must satisfy for this admin: a free name, existing groups
/// and, for a group admin, only its own groups and a group-scoped role.
fn check_new_user(
    api: &Api,
    session: &SessionRecord,
    username: &str,
    role: &str,
    group_ids: &[i64],
) -> Result<(), ApiError> {
    if api.store().get_user_by_username(username)?.is_some() {
        return Err(ApiError::conflict("a user with this name already exists"));
    }
    if let Some(missing) = api.first_missing_group(group_ids)? {
        return Err(ApiError::not_found(format!("group {missing} not found")));
    }
    if !is_global_role(&session.role) {
        let allowed_groups = api.store().get_user_groups(session.user_id)?;
        if group_ids.iter().any(|group_id| !allowed_groups.contains(group_id)) {
            return Err(ApiError::bad_request(
                "group admins can only assign users to their own groups",
            ));
        }
        if is_global_role(role) {
            return Err(ApiError::bad_request("group admins can only create group-scoped users"));
        }
    }
    Ok(())
}

/// The session of a user who may manage users (a global or group admin):
/// 403 for any other role.
fn require_user_admin(api: &Api, req: &Request) -> Result<SessionRecord, ApiError> {
    let session = api.require_role(req, "viewer")?;
    if !can_administer_users(&session.role) {
        return Err(ApiError::forbidden("permission denied"));
    }
    Ok(session)
}

/// PUT /api/users/:id: change a user's role and/or group membership (issue #64).
/// A global admin may set any role and any groups. A group admin may only act
/// on group-scoped users who share one of their groups: roles are limited to
/// group roles, a role change needs every group of the target to be the
/// admin's own, and the groups field replaces only the target's membership of
/// the admin's own groups. Sessions need no revocation: they hold only the user
/// id, so the next request already sees the new role and groups.
fn update_user(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    require_user_admin(api, req)?;
    let user_id = req.path_id()?;
    let body = parse_json_body(req)?;
    if !body.is_object() {
        return Err(ApiError::bad_request("request body must be a JSON object"));
    }

    let Some(target) = api.find_user_by_id(user_id)? else {
        return Err(ApiError::not_found("user not found"));
    };
    if target.built_in {
        return Err(ApiError::conflict("the built-in user cannot be modified"));
    }

    let mut role: Option<String> = None;
    if json::contains(&body, "role") {
        let normalized = normalize_role(&json::get_at::<String>(&body, "role")?);
        if !is_valid_role(&normalized) {
            return Err(ApiError::bad_request("invalid role"));
        }
        role = Some(normalized);
    }
    let mut group_ids: Option<Vec<i64>> = None;
    if json::contains(&body, "group_ids") {
        let ids = parse_group_ids(json::at(&body, "group_ids")?)?;
        validation::require_valid(validation::check_count("group_ids", ids.len(), limits::MAX_GROUP_IDS))?;
        if let Some(missing) = api.first_missing_group(&ids)? {
            return Err(ApiError::not_found(format!("group {missing} not found")));
        }
        group_ids = Some(ids);
    }
    if !json::contains(&body, "role") && !json::contains(&body, "group_ids") {
        return Err(ApiError::bad_request("role or group_ids is required"));
    }

    // The scope check, the merge of a group admin's memberships and the write
    // all happen in one store transaction. It holds the change lock, so a
    // change to the user's groups cannot land between another route's access
    // check and its write (a view created on access just revoked). The
    // admin's own role and groups are read again under it: an admin demoted
    // while this request waited is refused.
    let (changed, session) = {
        let (_change_guard, session) = api.change_lock_authorized(|| require_user_admin(api, req))?;
        let changed = api.store().update_user_access(
            user_id,
            role.as_deref(),
            group_ids.as_deref(),
            &api.scope_for(&session)?,
        )?;
        (changed, session)
    };
    check_refusal(changed)?;
    if changed == 0 {
        return Err(ApiError::not_found("user not found or built-in"));
    }
    log::info!(
        "Updated user access user_id={user_id} by={} role_changed={} groups_changed={}",
        session.username,
        u8::from(role.is_some()),
        u8::from(group_ids.is_some())
    );
    api.audit(
        "user_update",
        "success",
        &session.username,
        &api.client_ip(req),
        &format!("user_id={user_id}"),
    );
    res.set_json(&json!({ "ok": true }));
    Ok(())
}

/// Disable, enable and delete share one handler shape (issue #64): a global
/// admin may act on anyone, a group admin on users wholly inside their own
/// groups. The scope check runs inside the store write; the built-in user and
/// the last global admin are refused there too. `operation` returns the
/// store's row count or one of its refusal codes. Disabling also revokes the
/// user's sessions in the same transaction (#145), and enabling drops leftover
/// sessions only on a real disabled-to-enabled change; deleting needs neither,
/// since the sessions table cascades on user delete.
fn user_account_action(
    api: &Api,
    req: &Request,
    res: &mut Response,
    past_tense: &str,
    audit_event: &str,
    operation: impl FnOnce(i64, &UserScope) -> Result<i32, ApiError>,
) -> HandlerResult {
    require_user_admin(api, req)?;
    let user_id = req.path_id()?;
    // A change of access like a role change: under the change lock, with the
    // admin's own role and groups read again there.
    let (affected, session) = {
        let (_change_guard, session) = api.change_lock_authorized(|| require_user_admin(api, req))?;
        (operation(user_id, &api.scope_for(&session)?)?, session)
    };
    check_refusal(affected)?;
    if affected == 0 {
        // SEC-14: unknown id or the built_in guard refused the change; a
        // silent {"ok":true} hid both cases.
        return Err(ApiError::not_found("user not found or built-in"));
    }
    log::info!("{past_tense} user user_id={user_id}");
    api.audit(
        audit_event,
        "success",
        &session.username,
        &api.client_ip(req),
        &format!("user_id={user_id}"),
    );
    res.set_json(&json!({ "ok": true }));
    Ok(())
}

/// PUT /api/users/:id/disable: disable a user account (not built-in).
fn disable_user(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    user_account_action(api, req, res, "Disabled", "user_disable", |id, scope| {
        Ok(api.store().disable_user_and_revoke_sessions(id, scope)?)
    })
}

/// PUT /api/users/:id/enable: re-enable a user account.
fn enable_user(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    user_account_action(api, req, res, "Enabled", "user_enable", |id, scope| {
        // Defence in depth (#145): disabling already revoked the sessions, so
        // this drops any leftover only on a real disabled-to-enabled change,
        // in the same transaction. A retried enable of an enabled user
        // succeeds and must not sign out sessions created since.
        Ok(match api.store().enable_user_and_revoke_sessions(id, scope)? {
            None => 0, // no such user
            Some(OUT_OF_SCOPE) => OUT_OF_SCOPE,
            Some(_) => 1,
        })
    })
}

/// DELETE /api/users/:id: delete a user (not built-in).
fn delete_user(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    user_account_action(api, req, res, "Deleted", "user_delete", |id, scope| {
        Ok(api.store().delete_user(id, scope)?)
    })
}

/// PUT /api/users/:id/password: change a user's password (admin changes any,
/// user changes own).
fn change_password(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    let session = api.require_role(req, "viewer")?;
    let user_id = req.path_id()?;
    // Permission first, so a non-admin learns nothing about which ids exist:
    // they may only change their own password.
    let admin = normalize_role(&session.role) == "global_admin";
    if !admin && user_id != session.user_id {
        return Err(ApiError::forbidden("forbidden"));
    }
    let Some(target_user) = api.find_user_by_id(user_id)? else {
        return Err(ApiError::not_found("user not found"));
    };
    let body = parse_json_body(req)?;
    let password: String = json::get_at(&body, "password")?;
    validation::require_valid(validation::check_new_password("password", &password))?;
    let self_service = user_id == session.user_id;
    // Issue #145: changing your own password, whatever your role, proves
    // knowledge of the current one, so a stolen session cannot lock the owner
    // out. An admin resetting someone else's needs none. Wrong guesses count
    // against the login throttle under the keys login uses, so this route is no
    // cheaper to brute-force than login. The slot is given back unless the
    // guess was wrong.
    let remote = api.client_ip(req);
    if self_service {
        let current_password = match body.get("current_password").and_then(Value::as_str) {
            Some(current) => current,
            None => return Err(ApiError::bad_request("current_password is required")),
        };
        validation::require_valid(validation::check_length(
            "current_password",
            current_password,
            limits::PASSWORD_BYTES,
            false,
        ))?;
        // Both are the client's, so comparing them tells it nothing. The same
        // password would change nothing, yet end the user's other sessions.
        if password == current_password {
            return Err(ApiError::bad_request("password must differ from the current password"));
        }
        let mut reservation = LoginReservation::new(api, &session.username, &remote);
        let now = api.login_now();
        if let Some(denial) = api.reserve_login_attempt(&mut reservation, now) {
            api.audit(
                "password_change",
                "locked_out",
                &session.username,
                &remote,
                &target_user.username,
            );
            res.mark_audited();
            res.status = 429;
            res.set_header("Retry-After", denial.retry_after);
            res.set_json(&json!({ "error": denial.message }));
            return Ok(());
        }
        if !sodium::verify_password(&target_user.password_hash, current_password) {
            reservation.keep(); // a genuine credential failure stays counted
            api.audit(
                "password_change",
                "failure",
                &session.username,
                &remote,
                &target_user.username,
            );
            // Already audited as a failed password change; the post-routing
            // step must not add a permission_denied line for the same 403.
            res.mark_audited();
            return Err(ApiError::forbidden("current password is incorrect"));
        }
        reservation.release();
    } else if sodium::verify_password(&target_user.password_hash, &password) {
        // An admin's reset to the password the user has. Checked against the
        // stored hash, as the admin gives no current password.
        return Err(ApiError::bad_request("password must differ from the current password"));
    }
    // Issue #145: a new password invalidates existing logins. On a self-service
    // change the current session is kept (so the user is not logged out of the
    // page that made the change); an admin reset of another account revokes
    // all of that account's sessions. The store applies the new hash and the
    // revocation atomically, so a failure cannot leave the new password set
    // while old sessions stay valid.
    let new_hash = hash_password(&password)?;
    if self_service {
        api.after_current_password_verified(user_id);
    }
    // A password change ends sessions, so it holds the change lock like every
    // other change of access (after the hashing, which is slow). An admin's
    // role is read again under it. A self-service change is not checked again
    // here: its store write applies only while this request's session is
    // still live, in the same statement, and audits a session that ended.
    let (_change_guard, ()) = api.change_lock_authorized(|| {
        if self_service || normalize_role(&api.require_role(req, "viewer")?.role) == "global_admin" {
            Ok(())
        } else {
            Err(ApiError::forbidden("forbidden"))
        }
    })?;
    let revoked: Option<i32> = if self_service {
        // Applied only while the hash the current password was verified
        // against is still the stored one, the user is still enabled and this
        // request's session still exists. If an admin reset landed in between,
        // the reset wins: 409 Conflict (the request is valid but clashes with
        // the account's new state), nothing changed, no session revoked and no
        // success audited. The user can retry with the new password the admin
        // chose.
        let outcome = api.store().update_user_password_if_current_and_revoke_sessions(
            user_id,
            &target_user.password_hash,
            &new_hash,
            &req.cookie("tw_session"),
            &now_ms,
        )?;
        match outcome.status {
            PasswordChangeStatus::PasswordChanged => {
                api.audit(
                    "password_change",
                    "conflict",
                    &session.username,
                    &remote,
                    &target_user.username,
                );
                return Err(ApiError::conflict(
                    "password was changed by someone else; sign in again with the new one",
                ));
            }
            // The account was disabled, or this session was revoked or signed
            // out, after the session was checked: the request no longer speaks
            // for a live session, so it is refused as unauthenticated (even if
            // an enable followed) and nothing changes.
            PasswordChangeStatus::SessionEnded => {
                api.audit(
                    "password_change",
                    "session_ended",
                    &session.username,
                    &remote,
                    &target_user.username,
                );
                return Err(ApiError::unauthorized(
                    "session ended before the change was saved; sign in again",
                ));
            }
            PasswordChangeStatus::Changed => Some(outcome.revoked),
            PasswordChangeStatus::UserNotFound => None,
        }
    } else {
        api.store()
            .update_user_password_and_revoke_sessions(user_id, &new_hash, "")?
    };
    // No value: the user was deleted after the lookup above, so nothing changed
    // and nothing is audited as a success.
    let Some(revoked) = revoked else {
        return Err(ApiError::not_found("user not found"));
    };
    log::info!("Changed password for user_id={user_id} by={}", session.username);
    let source = api.client_ip(req);
    api.audit(
        "password_change",
        "success",
        &session.username,
        &source,
        &target_user.username,
    );
    if revoked > 0 {
        api.audit(
            "session_revoke",
            "success",
            &session.username,
            &source,
            &target_user.username,
        );
    }
    res.set_json(&json!({ "ok": true }));
    Ok(())
}
