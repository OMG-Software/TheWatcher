//! Signing in with the default password (ADR-0014): the password databases
//! made before ADR-0016 gave the built-in `thewatcher` account is published, so
//! it never opens a session. A sign-in that also gives `new_password` replaces
//! it and signs in with the new one.

mod support;

use serde_json::{Value, json};
use support::api::{ApiFixture, GLOBAL_TENANT_ID, HttpReply, Level, now_ms};
use support::captured_log::CapturedLog;
use thewatcher_server::sodium;
use thewatcher_server::store::{DEFAULT_ADMIN_PASSWORD, SessionRecord};

const NEW_PASSWORD: &str = "chosen-at-first-sign-in";

fn sign_in(fx: &ApiFixture, body: &Value) -> HttpReply {
    fx.client
        .post_json("/api/login", &[], &body.to_string())
        .expect("the server answers")
}

fn default_admin_sign_in(fx: &ApiFixture, new_password: Option<&str>) -> HttpReply {
    let mut body = json!({ "login": "thewatcher", "password": DEFAULT_ADMIN_PASSWORD });
    if let Some(new_password) = new_password {
        body["new_password"] = json!(new_password);
    }
    sign_in(fx, &body)
}

fn admin_id(fx: &ApiFixture) -> i64 {
    fx.store
        .get_user_by_login("thewatcher")
        .unwrap()
        .expect("the built-in admin exists")
        .user_id
}

/// A server over a database made before ADR-0016, whose built-in admin still
/// has the published default password. A new database never gives it.
fn server_from_an_older_release() -> ApiFixture {
    let fx = ApiFixture::new();
    let hash = sodium::hash_password(DEFAULT_ADMIN_PASSWORD).unwrap();
    fx.store.update_user_password(admin_id(&fx), &hash).unwrap();
    fx
}

fn status_with(fx: &ApiFixture, cookie: &str, path: &str) -> u16 {
    fx.client
        .get(path, &[("Cookie", cookie)])
        .map_or(0, |reply| reply.status)
}

fn requires_a_change(reply: &HttpReply) -> bool {
    reply.status == 403 && reply.json()["password_change_required"] == json!(true)
}

#[test]
fn given_an_older_database_when_the_admin_signs_in_with_the_default_password_then_no_session_is_opened_and_a_new_password_is_required()
 {
    // GIVEN a server whose built-in admin still has the default password, from an older release
    let fx = server_from_an_older_release();

    // WHEN the admin signs in with it
    let reply = default_admin_sign_in(&fx, None);

    // THEN no session is opened and the reply asks for a new password
    assert!(requires_a_change(&reply), "{} {}", reply.status, reply.text());
    assert!(!reply.has_header("Set-Cookie"));
}

#[test]
fn given_the_default_password_when_the_admin_signs_in_with_a_new_one_then_it_replaces_the_default_and_the_session_works()
 {
    // GIVEN a server whose built-in admin still has the default password, from an older release
    let fx = server_from_an_older_release();

    // WHEN the admin signs in with the default password and a new one
    let reply = default_admin_sign_in(&fx, Some(NEW_PASSWORD));

    // THEN the admin is signed in with a session that can do admin work
    assert_eq!(reply.status, 200, "{}", reply.text());
    assert_eq!(reply.json()["login"], json!("thewatcher"));
    assert_eq!(reply.json()["level"], json!("admin"));
    assert_eq!(reply.json()["global"], json!(true));
    let cookie = reply.session_cookie();
    assert!(!cookie.is_empty());
    assert_eq!(status_with(&fx, &cookie, "/api/users"), 200);
    // AND the default password no longer signs in, the new one does
    assert_eq!(default_admin_sign_in(&fx, None).status, 401);
    assert!(!fx.login("thewatcher", NEW_PASSWORD).is_empty());
}

#[test]
fn given_the_default_password_when_the_new_one_is_the_default_again_then_it_is_refused_and_nothing_changes() {
    // GIVEN a server whose built-in admin still has the default password, from an older release
    let fx = server_from_an_older_release();

    // WHEN the admin signs in giving the default password as the new one
    let reply = default_admin_sign_in(&fx, Some(DEFAULT_ADMIN_PASSWORD));

    // THEN the request is refused with no session, and the default still needs a change
    assert_eq!(reply.status, 400, "{}", reply.text());
    assert!(!reply.has_header("Set-Cookie"));
    assert!(requires_a_change(&default_admin_sign_in(&fx, None)));
}

#[test]
fn given_the_default_password_when_the_new_one_is_empty_or_too_long_then_it_is_refused_and_nothing_changes() {
    // GIVEN a server whose built-in admin still has the default password, from an older release
    let fx = server_from_an_older_release();

    // WHEN the admin signs in with an empty new password, then with one over the limit
    let empty = default_admin_sign_in(&fx, Some(""));
    let too_long = default_admin_sign_in(&fx, Some(&"x".repeat(257)));

    // THEN both are refused, and the default still needs a change
    assert_eq!(empty.status, 400, "{}", empty.text());
    assert_eq!(too_long.status, 400, "{}", too_long.text());
    assert!(requires_a_change(&default_admin_sign_in(&fx, None)));
}

#[test]
fn given_a_wrong_password_when_a_new_one_is_given_then_the_sign_in_fails_and_nothing_changes() {
    // GIVEN a server whose built-in admin still has the default password, from an older release
    let fx = server_from_an_older_release();

    // WHEN someone signs in as the admin with a wrong password and a new one
    let reply = sign_in(
        &fx,
        &json!({ "login": "thewatcher", "password": "not-the-password", "new_password": NEW_PASSWORD }),
    );

    // THEN the sign-in fails as any wrong password does, and nothing changes
    assert_eq!(reply.status, 401, "{}", reply.text());
    assert!(requires_a_change(&default_admin_sign_in(&fx, None)));
}

#[test]
fn given_sessions_of_the_admin_when_its_password_is_replaced_at_sign_in_then_they_are_revoked() {
    // GIVEN an admin session that predates the change (an upgrade keeps old sessions)
    let fx = server_from_an_older_release();
    let now = now_ms();
    fx.store
        .create_session(&SessionRecord {
            token: "before-the-change".to_string(),
            user_id: admin_id(&fx),
            created_at: now,
            expires_at: now + 3_600_000,
            ..SessionRecord::default()
        })
        .unwrap();
    assert_eq!(status_with(&fx, "tw_session=before-the-change", "/api/session"), 200);

    // WHEN the password is replaced at sign-in
    assert_eq!(default_admin_sign_in(&fx, Some(NEW_PASSWORD)).status, 200);

    // THEN the older session is revoked
    assert_eq!(status_with(&fx, "tw_session=before-the-change", "/api/session"), 401);
}

#[test]
fn given_any_account_whose_password_is_the_default_when_it_signs_in_then_a_new_password_is_required() {
    // GIVEN an account an admin gave the default password
    let fx = ApiFixture::new();
    let hash = sodium::hash_password(DEFAULT_ADMIN_PASSWORD).unwrap();
    fx.store
        .create_user(GLOBAL_TENANT_ID, "dana@x.test", &hash, Level::Viewer)
        .unwrap()
        .unwrap();

    // WHEN it signs in with that password
    let reply = sign_in(
        &fx,
        &json!({ "login": "dana@x.test", "password": DEFAULT_ADMIN_PASSWORD }),
    );

    // THEN no session is opened and a new password is required
    assert!(requires_a_change(&reply), "{} {}", reply.status, reply.text());
    assert!(!reply.has_header("Set-Cookie"));
}

#[test]
fn given_a_disabled_account_whose_password_is_the_default_when_it_signs_in_then_it_fails_like_a_wrong_password() {
    // GIVEN a disabled account with the default password
    let fx = ApiFixture::new();
    let hash = sodium::hash_password(DEFAULT_ADMIN_PASSWORD).unwrap();
    let dana = fx
        .store
        .create_user(GLOBAL_TENANT_ID, "dana@x.test", &hash, Level::Viewer)
        .unwrap()
        .unwrap();
    assert_eq!(fx.store.disable_user(dana, GLOBAL_TENANT_ID).unwrap(), 1);

    // WHEN it signs in with that password
    let reply = sign_in(
        &fx,
        &json!({ "login": "dana@x.test", "password": DEFAULT_ADMIN_PASSWORD }),
    );

    // THEN it fails as a wrong password does, without saying the password was right
    assert_eq!(reply.status, 401, "{}", reply.text());
    assert_eq!(reply.json()["password_change_required"], Value::Null);
}

#[test]
fn given_an_account_with_its_own_password_when_it_signs_in_with_a_new_one_then_the_new_one_replaces_it() {
    // GIVEN an account with a password of its own
    let fx = ApiFixture::new();
    let hash = sodium::hash_password("erin-own-password").unwrap();
    fx.store
        .create_user(GLOBAL_TENANT_ID, "erin@x.test", &hash, Level::Viewer)
        .unwrap()
        .unwrap();

    // WHEN it signs in with that password and a new one
    let reply = sign_in(
        &fx,
        &json!({ "login": "erin@x.test", "password": "erin-own-password", "new_password": "erin-next-password" }),
    );

    // THEN it is signed in, and only the new password works from now on
    assert_eq!(reply.status, 200, "{}", reply.text());
    assert!(fx.login("erin@x.test", "erin-own-password").is_empty());
    assert!(!fx.login("erin@x.test", "erin-next-password").is_empty());
}

#[test]
fn given_a_captured_log_when_the_default_password_is_refused_and_then_replaced_then_both_are_audited_and_no_password_is_logged()
 {
    // GIVEN a server whose admin still has the default password, and a captured log
    let log = CapturedLog::new();
    let fx = server_from_an_older_release();

    // WHEN the admin signs in with the default password, then replaces it at sign-in
    assert_eq!(default_admin_sign_in(&fx, None).status, 403);
    assert_eq!(default_admin_sign_in(&fx, Some(NEW_PASSWORD)).status, 200);

    // THEN the refusal and the change are audited, the refusal is not a permission denial
    assert!(log.eventually_contains("event=login outcome=success"));
    let text = log.read();
    assert!(
        text.contains("event=login outcome=password_change_required user=\"thewatcher\""),
        "{text}"
    );
    assert!(
        text.contains("event=password_change outcome=success user=\"thewatcher\""),
        "{text}"
    );
    assert!(!text.contains("event=permission_denied"), "{text}");
    // AND neither password is logged
    assert!(!text.contains(DEFAULT_ADMIN_PASSWORD));
    assert!(!text.contains(NEW_PASSWORD));
}
