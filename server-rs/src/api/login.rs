//! `POST /api/login`, `POST /api/logout` and `GET /api/session` (the session
//! routes of `ApiServer::setup_routes` in `server/api.cpp`).

use serde_json::json;

use crate::json;
use crate::sodium;
use crate::store::SessionRecord;

use super::Api;
use super::auth::normalize_role;
use super::error::{ApiError, HandlerResult};
use super::helpers::{now_ms, parse_json_body};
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
    let username: String = json::get_at(&body, "username")?;
    let password: String = json::get_at(&body, "password")?;

    // M-2: Reject absurdly long credentials before hashing. A NUL byte would
    // pass the throttle as its own key but be cut off where the store binds
    // the name as a C string, so the same account would be guessed under fresh
    // keys. Refuse it like any bad name.
    if username.len() > 64 || password.len() > 256 || username.contains('\0') {
        return Err(ApiError::bad_request("username or password invalid"));
    }

    // M-1 + SEC-12: login rate limiting. Fixed windows that RESET on expiry
    // (previously the lockout could never re-arm, allowing unlimited guessing
    // after the first 15 minutes):
    //  - per (client IP, username): 5 failures, so one client cannot lock an
    //    account out for everybody else;
    //  - per client IP across all usernames: 10 failures (spraying);
    //  - per username across all IPs: 50 failures, a high ceiling against
    //    distributed guessing.
    // The client IP honours X-Forwarded-For / X-Real-IP only from trusted
    // proxies (see client_ip). Expired entries are pruned so all maps stay
    // bounded.
    //
    // Issue #154: the limit check and the failure count happen in ONE critical
    // section. Each admitted attempt is counted up front (a reservation) and
    // the counters are released again on success, so concurrent requests
    // cannot all slip past the check while the slow password hash runs.
    let now = api.login_now();
    let remote = api.client_ip(req);
    let pair_key = format!("{remote}|{username}");
    api.purge_expired_sessions_if_due(now);
    let mut reservation = LoginReservation::new(api, &pair_key, &username, &remote);
    if let Some(denial) = api.reserve_login_attempt(&mut reservation, &pair_key, &username, &remote, now) {
        api.audit("login", "locked_out", &username, &remote, "");
        res.status = 429;
        res.set_header("Retry-After", denial.retry_after);
        res.set_json(&json!({ "error": denial.message }));
        return Ok(());
    }

    api.after_reservation(&username);

    // Issue #154: unknown and disabled users are verified against a dummy hash
    // so every failure path pays for one Argon2 run and response time does not
    // reveal which usernames exist.
    let user = api.store().get_user_by_username(&username)?;
    let usable = user.as_ref().filter(|user| !user.disabled);
    let hash = usable.map_or(api.dummy_password_hash.as_str(), |user| user.password_hash.as_str());
    let verified = sodium::verify_password(hash, &password);
    let Some(user) = usable.filter(|_| verified) else {
        reservation.keep(); // a genuine credential failure stays counted
        api.audit("login", "failure", &username, &remote, "");
        return Err(ApiError::unauthorized("invalid credentials"));
    };
    // Correct password: give back only this attempt's slot, so other in-flight
    // attempts keep theirs.
    reservation.release();

    let session = SessionRecord {
        token: sodium::random_hex(32)?,
        user_id: user.user_id,
        username: user.username.clone(),
        role: user.role.clone(),
        created_at: now,
        expires_at: now + SESSION_LIFETIME_MS,
    };
    // Created only if the hash that was just verified is still the user's
    // current one, so a login that raced a password reset or a disable cannot
    // outlive the revocation.
    if !api
        .store()
        .create_session_if_credentials_current(&session, &user.password_hash)?
    {
        api.audit("login", "failure", &username, &remote, "");
        return Err(ApiError::unauthorized("invalid credentials"));
    }
    api.audit("login", "success", &user.username, &remote, "");
    res.set_header(
        "Set-Cookie",
        &format!(
            "tw_session={}; Path=/; HttpOnly; SameSite=Strict; Secure; Max-Age=28800",
            session.token
        ),
    );
    res.set_json(&json!({
        "username": user.username,
        "role": normalize_role(&user.role),
    }));
    Ok(())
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
            api.audit("logout", "success", &session.username, &api.client_ip(req), "");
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
    let session = api
        .current_session(req)?
        .ok_or_else(|| ApiError::unauthorized("authentication required"))?;
    res.set_json(&json!({
        "username": session.username,
        "role": normalize_role(&session.role),
    }));
    Ok(())
}
