//! `POST /api/login`, `POST /api/logout` and `GET /api/session` (the session
//! routes of `ApiServer::setup_routes` in `server/api.cpp`). Unlike the C++
//! server, a password meant only for the first sign-in opens no session: the
//! published default (ADR-0014) and the built-in admin's generated first
//! password (ADR-0016). The sign-in must also give `new_password`, which
//! replaces it.

use serde_json::{Value, json};

use crate::access::{GLOBAL_TENANT_ID, login_key};
use crate::initial_password;
use crate::json;
use crate::session_token::public_session_id;
use crate::sodium;
use crate::store::{DEFAULT_ADMIN_PASSWORD, INITIAL_ADMIN_PASSWORD_HASH_SETTING, SessionRecord};
use crate::validation::{self, limits};

use super::Api;
use super::error::{ApiError, HandlerResult};
use super::helpers::{hash_password, now_ms, parse_json_body};
use super::origin::rejects_unsafe_browser_origin;
use super::request::Request;
use super::response::Response;
use super::router::Routes;
use super::throttle::LoginReservation;

pub(super) fn register(routes: &mut Routes) {
    routes.post("/api/login", login);
    routes.post("/api/logout", logout);
    routes.get("/api/session", session);
}

/// Sessions last eight hours.
const SESSION_LIFETIME_MS: i64 = 8 * 60 * 60 * 1000;

fn login(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    // A page on another origin must not sign the browser in, even with
    // credentials it supplies itself (login CSRF): the victim would then work
    // in the attacker's account. Checked before the body or the throttle, as
    // the other state-changing routes do.
    if rejects_unsafe_browser_origin(req) {
        return Err(ApiError::forbidden("cross-origin request rejected"));
    }
    let body = parse_json_body(req)?;
    // ADR-0020: an email address, or `thewatcher` for the built-in admin. Its
    // form is not checked here: any login that is not an account fails like a
    // wrong password.
    let login: String = json::get_at(&body, "login")?;
    let password: String = json::get_at(&body, "password")?;

    // M-2: Reject absurdly long credentials before hashing. A NUL byte would
    // pass the throttle as its own key but be cut off where the store binds
    // the login as a C string, so the same account would be guessed under
    // fresh keys. Refuse it like any bad login.
    if login.len() > limits::LOGIN_BYTES || password.len() > limits::PASSWORD_BYTES || login.contains('\0') {
        return Err(ApiError::bad_request("login or password invalid"));
    }
    // The throttle counts by the login's key, the lower case the account is
    // found by, so other capitals earn no fresh allowance (ADR-0020).
    let key = login_key(&login);
    // Optional: a new password that replaces the current one as part of the
    // sign-in. Checked before the throttle and the slow hash, like the
    // credentials, against the rules for any new password. Setting the current
    // one again would only ask for a change once more; comparing the two
    // strings the client sent tells it nothing it did not know.
    let new_password = match body.get("new_password") {
        None => None,
        Some(Value::String(new_password)) => {
            validation::require_valid(validation::check_new_password("new_password", new_password))?;
            if *new_password == password {
                return Err(ApiError::bad_request(
                    "new_password must differ from the current password",
                ));
            }
            Some(new_password.clone())
        }
        Some(_) => return Err(ApiError::bad_request("new_password must be a string")),
    };

    // M-1 + SEC-12: login rate limiting. Fixed windows that RESET on expiry
    // (previously the lockout could never re-arm, allowing unlimited guessing
    // after the first 15 minutes):
    //  - per (client IP, login): 5 failures, so one client cannot lock an
    //    account out for everybody else;
    //  - per client IP across all logins: 10 failures (spraying);
    //  - per login across all IPs: 50 failures, a high ceiling against
    //    distributed guessing.
    // The client IP honours X-Forwarded-For / X-Real-IP only from trusted
    // proxies (see client_ip). An IPv6 client counts as its /64 network
    // (see throttle_source); the audit log keeps the full address. Expired entries are pruned so all maps stay
    // bounded.
    //
    // Issue #154: the limit check and the failure count happen in ONE critical
    // section. Each admitted attempt is counted up front (a reservation) and
    // the counters are released again on success, so concurrent requests
    // cannot all slip past the check while the slow password hash runs.
    let now = api.login_now();
    let remote = api.client_ip(req);
    api.purge_expired_sessions_if_due(now);
    let mut reservation = LoginReservation::new(api, &key, &remote);
    if let Some(denial) = api.reserve_login_attempt(&mut reservation, now) {
        api.audit("login", "locked_out", &login, &remote, "");
        res.status = 429;
        res.set_header("Retry-After", denial.retry_after);
        res.set_json(&json!({ "error": denial.message }));
        return Ok(());
    }

    api.after_reservation(&key);

    // Issue #154: unknown and disabled users are verified against a dummy hash
    // so every failure path pays for one Argon2 run and response time does not
    // reveal which logins exist.
    let user = api.store().get_user_by_login(&login)?;
    let usable = user.as_ref().filter(|user| !user.disabled);
    let hash = usable.map_or(api.dummy_password_hash.as_str(), |user| user.password_hash.as_str());
    let verified = sodium::verify_password(hash, &password);
    let Some(user) = usable.filter(|_| verified) else {
        reservation.keep(); // a genuine credential failure stays counted
        api.audit("login", "failure", &login, &remote, "");
        return Err(ApiError::unauthorized("invalid credentials"));
    };
    // Correct password: give back only this attempt's slot, so other in-flight
    // attempts keep theirs.
    reservation.release();

    // A password meant only for the first sign-in opens no session. Only now,
    // once the password is verified, so a wrong guess and a disabled account
    // still fail as above.
    // - ADR-0014: the published default, whichever account has it (databases
    //   made before ADR-0016).
    // - ADR-0016: the first password of a new database's built-in admin, while
    //   the account still has the hash it was created with. Any new password
    //   gets a new salt, so this holds whichever route changed it.
    // - ADR-0018: a password someone else chose, such as a new tenant's first
    //   admin's, until the account's own user sets one.
    let published = password == DEFAULT_ADMIN_PASSWORD;
    let initial = api.store().get_setting(INITIAL_ADMIN_PASSWORD_HASH_SETTING, "")?;
    let first_password = !initial.is_empty() && initial == user.password_hash;
    if new_password.is_none() && (published || first_password || user.password_change_required) {
        api.audit("login", "password_change_required", &user.login, &remote, "");
        // Already audited; the post-routing step must not add a
        // permission_denied line for the same 403.
        res.mark_audited();
        res.status = 403;
        let which = if published { "default" } else { "initial" };
        res.set_json(&json!({
            "error": format!("the {which} password must be changed: sign in again with new_password"),
            "password_change_required": true,
        }));
        return Ok(());
    }

    let session = SessionRecord {
        token: sodium::random_hex(32)?,
        user_id: user.user_id,
        login: user.login.clone(),
        tenant_id: user.tenant_id,
        user_tenant_id: user.tenant_id,
        global: user.tenant_id == GLOBAL_TENANT_ID,
        level: user.level,
        created_at: now,
        expires_at: now + SESSION_LIFETIME_MS,
    };
    let started = match &new_password {
        // Created only if the hash that was just verified is still the user's
        // current one, so a login that raced a password reset or a disable
        // cannot outlive the revocation.
        None => api
            .store()
            .create_session_if_credentials_current(&session, &user.password_hash)?
            .then_some(0),
        Some(new_password) => {
            let new_hash = hash_password(new_password)?;
            // A password change ends sessions, so it holds the change lock
            // like every other change of access (after the hashing, which is
            // slow). The store applies the new hash, ends every older session
            // and starts this one in one transaction, and only while the hash
            // verified above is still the user's and the user is enabled.
            let _change_guard = api.change_lock();
            api.store()
                .update_user_password_if_current_and_create_session(&session, &user.password_hash, &new_hash)?
        }
    };
    let Some(revoked) = started else {
        api.audit("login", "failure", &login, &remote, "");
        return Err(ApiError::unauthorized("invalid credentials"));
    };
    if new_password.is_some() {
        api.audit("password_change", "success", &user.login, &remote, &user.login);
        if revoked > 0 {
            api.audit("session_revoke", "success", &user.login, &remote, &user.login);
        }
        // ADR-0016: the copy kept for the first sign-in has done its job.
        if first_password && let Some(file) = api.initial_password_file() {
            initial_password::delete_once_replaced(&file);
        }
    }
    api.audit("login", "success", &user.login, &remote, "");
    res.set_header(
        "Set-Cookie",
        &format!(
            "tw_session={}; Path=/; HttpOnly; SameSite=Strict; Secure; Max-Age=28800",
            session.token
        ),
    );
    res.set_json(&session_to_json(&session)?);
    Ok(())
}

/// Who is signed in: the login, the level, the user's own tenant (whichever
/// tenant the request named) and whether it is the global one.
fn session_to_json(session: &SessionRecord) -> Result<Value, ApiError> {
    Ok(json!({
        "session_id": public_session_id(&session.token)?,
        "user_id": session.user_id,
        "login": session.login,
        "level": session.level.name(),
        "tenant_id": session.user_tenant_id,
        "global": session.global,
    }))
}

fn logout(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    if rejects_unsafe_browser_origin(req) {
        return Err(ApiError::forbidden("cross-origin request rejected"));
    }

    let token = req.cookie("tw_session");
    if !token.is_empty() {
        let session = api.store().get_session(&token, now_ms())?;
        api.store().delete_session(&token)?;
        // Recorded only once the session is really gone.
        if let Some(session) = session {
            api.audit("logout", "success", &session.login, &api.client_ip(req), "");
        }
    }
    res.set_header(
        "Set-Cookie",
        "tw_session=; Path=/; HttpOnly; SameSite=Strict; Secure; Max-Age=0",
    );
    res.set_json(&json!({ "ok": true }));
    Ok(())
}

fn session(api: &Api, req: &Request, res: &mut Response) -> HandlerResult {
    // The user's own, whatever tenant the request names: the tenant header is
    // not read, so a stale or unknown tenant in it cannot hide who is signed in.
    let session = api.require_signed_in(req)?;
    res.set_json(&session_to_json(&session)?);
    Ok(())
}
