//! `/api/users`: list, create, disable, enable, delete and change password,
//! within the session's tenant (ADR-0018). What a user may do comes from
//! their groups (ADR-0019), changed through `/api/groups/:id/members`.

use serde_json::{Value, json};

use crate::access::{Level, login_key};
use crate::json;
use crate::sodium;
use crate::store::{OUT_OF_SCOPE, PasswordChangeStatus};
use crate::validation::{self, limits};

use super::Api;
use super::auth::check_refusal;
use super::error::{ApiError, HandlerResult};
use super::helpers::{hash_password, now_ms, parse_json_body};
use super::render::user_to_json;
use super::request::Request;
use super::response::Response;
use super::router::Routes;
use super::throttle::LoginReservation;

pub(super) fn register(routes: &mut Routes) {
    routes.get("/api/users", list_users);
    routes.post("/api/users", create_user);
    routes.put("/api/users/:id/disable", disable_user);
    routes.put("/api/users/:id/enable", enable_user);
    routes.delete("/api/users/:id", delete_user);
    routes.put("/api/users/:id/password", change_password);
}

/// GET /api/users: the users of the session's tenant, with their groups.
fn list_users(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    let session = api.require_level(req, Level::Viewer)?;
    let mut users = Vec::new();
    for user in api.store().list_users(session.tenant_id)? {
        let group_ids = api.store().get_user_groups(user.user_id)?;
        users.push(user_to_json(&user, &group_ids));
    }
    res.set_json(&Value::Array(users));
    Ok(())
}

/// POST /api/users: an admin adds a user to their own tenant, in one group
/// (`group`, viewer when absent). The login is an email address (ADR-0020).
fn create_user(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    // Refuses a non-admin before any password hashing; the creation checks
    // again under the change lock below.
    api.require_level(req, Level::Admin)?;
    let body = parse_json_body(req)?;
    let login: String = json::get_at(&body, "login")?;
    let password: String = json::get_at(&body, "password")?;
    let group: String = json::value(&body, "group", Level::Viewer.name().to_string())?;
    validation::require_valid(validation::check_login("login", &login))?;
    validation::require_valid(validation::check_new_password("password", &password))?;
    let Some(level) = Level::from_name(&group) else {
        return Err(ApiError::bad_request("group must be viewer, operator or admin"));
    };
    // Checked here so a taken login costs no password hashing; the store's
    // insert decides in the end, so two requests for one login cannot both
    // succeed.
    if api.store().get_user_by_login(&login)?.is_some() {
        return Err(ApiError::conflict("a user with this login already exists"));
    }
    let password_hash = hash_password(&password)?;

    // A new user's group gives access like a change of groups does, so the
    // creation holds the change lock, and the admin's own level is read again
    // under it: an admin taken out of the admin group while the password was
    // hashed creates nothing. The session checked there is the one the log
    // and the audit name.
    let (created, session) = {
        let (_change_guard, session) = api.change_lock_authorized(|| api.require_level(req, Level::Admin))?;
        let created = api
            .store()
            .create_user(session.tenant_id, &login, &password_hash, level)?;
        (created, session)
    };
    let Some(user_id) = created else {
        return Err(ApiError::conflict("a user with this login already exists"));
    };
    log::info!(
        // Quoted: a login may hold characters that pass for more fields.
        "Created user login={login:?} tenant_id={} group={}",
        session.tenant_id,
        level.name()
    );
    api.audit_as(&session, "user_create", "success", &api.client_ip(req), &login);
    res.set_json(&json!({ "user_id": user_id }));
    Ok(())
}

/// Disable, enable and delete share one handler shape: an admin acts on the
/// users of their own tenant. The tenant check runs inside the store write;
/// the built-in user and the tenant's last admin are refused there too.
/// `operation` returns the store's row count or one of its refusal codes.
/// Disabling also revokes the user's sessions in the same transaction (#145),
/// and enabling drops leftover sessions only on a real disabled-to-enabled
/// change; deleting needs neither, since the sessions table cascades on user
/// delete.
fn user_account_action(
    api: &Api,
    req: &Request,
    res: &mut Response,
    past_tense: &str,
    audit_event: &str,
    operation: impl FnOnce(i64, i64) -> Result<i32, ApiError>,
) -> HandlerResult {
    api.require_level(req, Level::Admin)?;
    let user_id = req.path_id()?;
    // A change of access: under the change lock, with the admin's own level
    // read again there.
    let (affected, session) = {
        let (_change_guard, session) = api.change_lock_authorized(|| api.require_level(req, Level::Admin))?;
        (operation(user_id, session.tenant_id)?, session)
    };
    check_refusal(affected)?;
    if affected == 0 {
        // SEC-14: unknown id or the built_in guard refused the change; a
        // silent {"ok":true} hid both cases.
        return Err(ApiError::not_found("user not found or built-in"));
    }
    log::info!("{past_tense} user user_id={user_id}");
    api.audit_as(
        &session,
        audit_event,
        "success",
        &api.client_ip(req),
        &format!("user_id={user_id}"),
    );
    res.set_json(&json!({ "ok": true }));
    Ok(())
}

/// PUT /api/users/:id/disable: disable a user account (not built-in).
fn disable_user(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    user_account_action(api, req, res, "Disabled", "user_disable", |id, tenant_id| {
        Ok(api.store().disable_user_and_revoke_sessions(id, tenant_id)?)
    })
}

/// PUT /api/users/:id/enable: re-enable a user account.
fn enable_user(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    user_account_action(api, req, res, "Enabled", "user_enable", |id, tenant_id| {
        // Defence in depth (#145): disabling already revoked the sessions, so
        // this drops any leftover only on a real disabled-to-enabled change,
        // in the same transaction. A retried enable of an enabled user
        // succeeds and must not sign out sessions created since.
        Ok(match api.store().enable_user_and_revoke_sessions(id, tenant_id)? {
            None => 0, // no such user
            Some(OUT_OF_SCOPE) => OUT_OF_SCOPE,
            Some(_) => 1,
        })
    })
}

/// DELETE /api/users/:id: delete a user (not built-in).
fn delete_user(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    user_account_action(api, req, res, "Deleted", "user_delete", |id, tenant_id| {
        Ok(api.store().delete_user(id, tenant_id)?)
    })
}

/// PUT /api/users/:id/password: change a user's password (an admin changes
/// any of their tenant's, a user their own).
fn change_password(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    // Your own password is yours whatever tenant the request names (ADR-0018):
    // the tenant header is not read for it. Anyone else's goes through the
    // header, and must belong to the tenant acted in.
    let own = api.require_signed_in(req)?;
    let user_id = req.path_id()?;
    let session = if user_id == own.user_id {
        own
    } else {
        api.require_level(req, Level::Viewer)?
    };
    // Permission first, so a non-admin learns nothing about which ids exist:
    // they may only change their own password.
    let admin = session.level == Level::Admin;
    if !admin && user_id != session.user_id {
        return Err(ApiError::forbidden("forbidden"));
    }
    let target_user = if user_id == session.user_id {
        api.store()
            .get_user(user_id)?
            .ok_or_else(|| ApiError::not_found("user not found"))?
    } else {
        api.user_in_tenant(&session, user_id)?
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
        let mut reservation = LoginReservation::new(api, &login_key(&session.login), &remote);
        let now = api.login_now();
        if let Some(denial) = api.reserve_login_attempt(&mut reservation, now) {
            api.audit_as(&session, "password_change", "locked_out", &remote, &target_user.login);
            res.mark_audited();
            res.status = 429;
            res.set_header("Retry-After", denial.retry_after);
            res.set_json(&json!({ "error": denial.message }));
            return Ok(());
        }
        if !sodium::verify_password(&target_user.password_hash, current_password) {
            reservation.keep(); // a genuine credential failure stays counted
            api.audit_as(&session, "password_change", "failure", &remote, &target_user.login);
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
    // level is read again under it. A self-service change is not checked
    // again here: its store write applies only while this request's session
    // is still live, in the same statement, and audits a session that ended.
    let (_change_guard, ()) = api.change_lock_authorized(|| {
        if self_service || api.require_level(req, Level::Viewer)?.level == Level::Admin {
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
                api.audit_as(&session, "password_change", "conflict", &remote, &target_user.login);
                return Err(ApiError::conflict(
                    "password was changed by someone else; sign in again with the new one",
                ));
            }
            // The account was disabled, or this session was revoked or signed
            // out, after the session was checked: the request no longer speaks
            // for a live session, so it is refused as unauthenticated (even if
            // an enable followed) and nothing changes.
            PasswordChangeStatus::SessionEnded => {
                api.audit_as(
                    &session,
                    "password_change",
                    "session_ended",
                    &remote,
                    &target_user.login,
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
    log::info!("Changed password for user_id={user_id} by={}", session.login);
    let source = api.client_ip(req);
    api.audit_as(&session, "password_change", "success", &source, &target_user.login);
    if revoked > 0 {
        api.audit_as(&session, "session_revoke", "success", &source, &target_user.login);
    }
    res.set_json(&json!({ "ok": true }));
    Ok(())
}
