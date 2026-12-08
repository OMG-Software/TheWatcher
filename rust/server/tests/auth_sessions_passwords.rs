//! Session revocation on password changes, disable and delete, opportunistic
//! purging and authentication audit logging (issues #145 and #70). Port of the
//! first half of `server_tests/auth_sessions_test.cpp`.
//!
//! "The store revokes and purges sessions" is already covered by
//! `store_sessions.rs` (the revoke-except-one, revoke-all and purge tests).

mod support;

use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use serde_json::json;
use support::api::{ApiFixture, now_ms};
use thewatcher::log_settings::LogLevel;
use thewatcher_server::sodium;
use thewatcher_server::store::{SessionRecord, make_store};

const HOUR_MS: i64 = 3_600_000;

fn hash_for(password: &str) -> String {
    sodium::hash_password(password).unwrap()
}

fn make_session(token: &str, user_id: i64, expires_at: i64) -> SessionRecord {
    SessionRecord {
        token: token.to_string(),
        user_id,
        created_at: 0,
        expires_at,
        ..SessionRecord::default()
    }
}

/// Points the process-wide log file at a scratch file for the lifetime of the
/// object so audit lines can be read back. The logger is global, so holders
/// are serialised.
struct CapturedLog {
    _dir: tempfile::TempDir,
    path: PathBuf,
    _guard: MutexGuard<'static, ()>,
}

static LOG_LOCK: Mutex<()> = Mutex::new(());

impl CapturedLog {
    fn new() -> Self {
        let guard = LOG_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.log");
        let logger = thewatcher::logging::install();
        logger.set_file_level(LogLevel::Notice);
        logger.set_log_file_path(&path).unwrap();
        Self {
            _dir: dir,
            path,
            _guard: guard,
        }
    }

    fn read(&self) -> String {
        std::fs::read_to_string(&self.path).unwrap_or_default()
    }

    /// True once the log contains `needle`. Notice entries are flushed on write.
    fn eventually_contains(&self, needle: &str) -> bool {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if self.read().contains(needle) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        false
    }
}

impl Drop for CapturedLog {
    fn drop(&mut self) {
        // Close the scratch file before its directory goes away.
        thewatcher::logging::install().finish();
    }
}

fn password_path(user_id: i64) -> String {
    format!("/api/users/{user_id}/password")
}

#[test]
fn given_an_admin_and_a_user_with_sessions_when_the_admin_resets_the_password_then_every_session_of_that_user_is_revoked()
 {
    // GIVEN an admin and a second user, each with a live session
    let fx = ApiFixture::new();
    let admin = fx.login("thewatcher", "look_at_me");
    assert!(!admin.is_empty());
    let user_id = fx.create_user(&admin, "carol", "carol-pass-1", "global_viewer");
    let carol_a = fx.login("carol", "carol-pass-1");
    let carol_b = fx.login("carol", "carol-pass-1");
    assert!(!carol_a.is_empty() && !carol_b.is_empty());

    // WHEN the admin resets that user's password
    assert_eq!(
        fx.put(&admin, &password_path(user_id), r#"{"password":"carol-pass-2"}"#),
        200
    );

    // THEN every session of that user is revoked and the admin keeps theirs
    assert_eq!(fx.session_status(&carol_a), 401);
    assert_eq!(fx.session_status(&carol_b), 401);
    assert_eq!(fx.session_status(&admin), 200);
    // AND the new password logs in
    assert!(!fx.login("carol", "carol-pass-2").is_empty());
}

#[test]
fn given_a_user_with_two_sessions_when_they_change_their_own_password_then_the_current_session_survives_and_the_other_is_revoked()
 {
    // GIVEN an admin and a second user, each with a live session
    let fx = ApiFixture::new();
    let admin = fx.login("thewatcher", "look_at_me");
    let user_id = fx.create_user(&admin, "carol", "carol-pass-1", "global_viewer");
    let carol_a = fx.login("carol", "carol-pass-1");
    let carol_b = fx.login("carol", "carol-pass-1");

    // WHEN the user changes their own password from one session
    assert_eq!(
        fx.put(
            &carol_a,
            &password_path(user_id),
            r#"{"password":"carol-pass-3","current_password":"carol-pass-1"}"#
        ),
        200
    );

    // THEN the current session survives and the user's other sessions are revoked
    assert_eq!(fx.session_status(&carol_a), 200);
    assert_eq!(fx.session_status(&carol_b), 401);
}

/// An admin and a second user, each with two live sessions.
struct CurrentPasswordWorld {
    log: CapturedLog,
    fx: ApiFixture,
    admin_a: String,
    admin_b: String,
    carol_a: String,
    carol_b: String,
    carol_path: String,
}

impl CurrentPasswordWorld {
    fn new() -> Self {
        let log = CapturedLog::new();
        let fx = ApiFixture::new();
        let admin_a = fx.login("thewatcher", "look_at_me");
        let admin_b = fx.login("thewatcher", "look_at_me");
        assert!(!admin_a.is_empty() && !admin_b.is_empty());
        let carol_id = fx.create_user(&admin_a, "carol", "carol-pass-1", "global_viewer");
        let carol_a = fx.login("carol", "carol-pass-1");
        let carol_b = fx.login("carol", "carol-pass-1");
        assert!(!carol_a.is_empty() && !carol_b.is_empty());
        Self {
            log,
            fx,
            admin_a,
            admin_b,
            carol_a,
            carol_b,
            carol_path: password_path(carol_id),
        }
    }

    /// Nothing may have changed: the old password still works and no session
    /// of the user was revoked.
    fn expect_unchanged(&self) {
        assert_eq!(self.fx.session_status(&self.carol_a), 200);
        assert_eq!(self.fx.session_status(&self.carol_b), 200);
        assert!(!self.fx.login("carol", "carol-pass-1").is_empty());
        assert!(self.fx.login("carol", "carol-pass-new").is_empty());
    }
}

#[test]
fn given_two_users_when_the_user_omits_current_password_then_it_is_rejected_with_400_and_nothing_changes() {
    // GIVEN an admin and a second user, each with two live sessions
    let w = CurrentPasswordWorld::new();
    // WHEN the user omits current_password
    let status = w.fx.put(&w.carol_a, &w.carol_path, r#"{"password":"carol-pass-new"}"#);
    // THEN the request is rejected with 400 and nothing changes
    assert_eq!(status, 400);
    w.expect_unchanged();
}

#[test]
fn given_two_users_when_current_password_is_not_a_string_then_it_is_rejected_with_400_and_nothing_changes() {
    // GIVEN an admin and a second user, each with two live sessions
    let w = CurrentPasswordWorld::new();
    // WHEN the user sends a current_password that is not a string
    let status = w.fx.put(
        &w.carol_a,
        &w.carol_path,
        r#"{"password":"carol-pass-new","current_password":12345}"#,
    );
    // THEN the request is rejected with 400 and nothing changes
    assert_eq!(status, 400);
    w.expect_unchanged();
}

#[test]
fn given_two_users_when_the_wrong_current_password_is_sent_then_it_is_refused_with_403_and_nothing_changes() {
    // GIVEN an admin and a second user, each with two live sessions
    let w = CurrentPasswordWorld::new();
    // WHEN the user sends the wrong current_password
    let reply =
        w.fx.client
            .put_json(
                &w.carol_path,
                &[("Cookie", &w.carol_a)],
                r#"{"password":"carol-pass-new","current_password":"not-my-password"}"#,
            )
            .unwrap();
    // THEN the request is refused with 403, nothing changes and no session is revoked
    assert_eq!(reply.status, 403);
    assert_eq!(reply.json()["error"], "current password is incorrect");
    w.expect_unchanged();
}

#[test]
fn given_two_users_when_the_wrong_current_password_is_sent_then_the_failure_is_audited_without_logging_either_password()
{
    // GIVEN an admin and a second user, each with two live sessions
    let w = CurrentPasswordWorld::new();
    // WHEN the user sends the wrong current_password
    let status = w.fx.put(
        &w.carol_a,
        &w.carol_path,
        r#"{"password":"carol-pass-new","current_password":"not-my-password"}"#,
    );
    assert_eq!(status, 403);
    // THEN the failure is audited without logging either password
    assert!(w.log.eventually_contains("event=password_change outcome=failure"));
    let text = w.log.read();
    assert!(!text.contains("not-my-password"));
    assert!(!text.contains("carol-pass-new"));
}

#[test]
fn given_two_users_when_the_correct_current_password_is_sent_then_the_password_changes_the_current_session_survives_and_the_other_is_revoked()
 {
    // GIVEN an admin and a second user, each with two live sessions
    let w = CurrentPasswordWorld::new();
    // WHEN the user sends the correct current_password
    assert_eq!(
        w.fx.put(
            &w.carol_a,
            &w.carol_path,
            r#"{"password":"carol-pass-new","current_password":"carol-pass-1"}"#
        ),
        200
    );
    // THEN the password changes, the current session survives and the other is revoked
    assert_eq!(w.fx.session_status(&w.carol_a), 200);
    assert_eq!(w.fx.session_status(&w.carol_b), 401);
    assert!(!w.fx.login("carol", "carol-pass-new").is_empty());
    assert!(w.fx.login("carol", "carol-pass-1").is_empty());
}

#[test]
fn given_a_global_admin_when_they_change_their_own_password_without_the_current_one_then_it_is_rejected_with_400() {
    // GIVEN an admin with two sessions
    let w = CurrentPasswordWorld::new();
    // WHEN the admin changes their own password without the current one
    let status =
        w.fx.put(&w.admin_a, "/api/users/1/password", r#"{"password":"admin-pass-new"}"#);
    // THEN the request is rejected with 400 as for any other role
    assert_eq!(status, 400);
    assert_eq!(w.fx.session_status(&w.admin_b), 200);
    assert!(!w.fx.login("thewatcher", "look_at_me").is_empty());
}

#[test]
fn given_a_global_admin_when_they_change_their_own_password_with_a_wrong_current_one_then_it_is_refused_with_403() {
    // GIVEN an admin with two sessions
    let w = CurrentPasswordWorld::new();
    // WHEN the admin changes their own password with a wrong current one
    let status = w.fx.put(
        &w.admin_a,
        "/api/users/1/password",
        r#"{"password":"admin-pass-new","current_password":"wrong"}"#,
    );
    // THEN the request is refused with 403 and nothing changes
    assert_eq!(status, 403);
    assert_eq!(w.fx.session_status(&w.admin_b), 200);
    assert!(!w.fx.login("thewatcher", "look_at_me").is_empty());
}

#[test]
fn given_a_global_admin_when_they_change_their_own_password_with_the_correct_current_one_then_their_other_session_is_revoked()
 {
    // GIVEN an admin with two sessions
    let w = CurrentPasswordWorld::new();
    // WHEN the admin changes their own password with the correct current one
    assert_eq!(
        w.fx.put(
            &w.admin_a,
            "/api/users/1/password",
            r#"{"password":"admin-pass-new","current_password":"look_at_me"}"#
        ),
        200
    );
    // THEN the password changes and the admin's other session is revoked
    assert_eq!(w.fx.session_status(&w.admin_a), 200);
    assert_eq!(w.fx.session_status(&w.admin_b), 401);
    assert!(!w.fx.login("thewatcher", "admin-pass-new").is_empty());
}

#[test]
fn given_a_global_admin_when_they_reset_another_users_password_with_a_wrong_current_password_then_the_reset_succeeds() {
    // GIVEN an admin and a second user
    let w = CurrentPasswordWorld::new();
    // WHEN the admin resets another user's password and the body carries a wrong current_password
    let status = w.fx.put(
        &w.admin_a,
        &w.carol_path,
        r#"{"password":"carol-pass-new","current_password":"ignored-for-resets"}"#,
    );
    // THEN the reset succeeds because resets never need the current password
    assert_eq!(status, 200);
    assert!(!w.fx.login("carol", "carol-pass-new").is_empty());
}

/// A user with a live session, as the wrong-guess scenarios need.
fn throttle_world() -> (ApiFixture, String, String, String) {
    let fx = ApiFixture::new();
    let admin = fx.login("thewatcher", "look_at_me");
    let carol_id = fx.create_user(&admin, "carol", "carol-pass-1", "global_viewer");
    let carol = fx.login("carol", "carol-pass-1");
    assert!(!carol.is_empty());
    (
        fx,
        carol,
        password_path(carol_id),
        r#"{"password":"carol-pass-new","current_password":"guess"}"#.to_string(),
    )
}

#[test]
fn given_five_wrong_guesses_when_the_correct_current_password_follows_then_the_attempt_is_throttled_and_nothing_changes()
 {
    // GIVEN a user with a live session
    let (fx, carol, path, wrong) = throttle_world();
    // Read before any attempt, so the final check does not depend on login.
    let stored_hash_before = fx.store.get_user_by_username("carol").unwrap().unwrap().password_hash;
    // WHEN the session guesses the current password five times
    for _ in 0..5 {
        assert_eq!(fx.put(&carol, &path, &wrong), 403);
    }
    // THEN the next attempt is throttled even with the correct password
    let reply = fx
        .client
        .put_json(
            &path,
            &[("Cookie", &carol)],
            r#"{"password":"carol-pass-new","current_password":"carol-pass-1"}"#,
        )
        .unwrap();
    assert_eq!(reply.status, 429);
    assert!(!reply.header("Retry-After").is_empty());
    assert_eq!(fx.session_status(&carol), 200);
    assert_eq!(
        fx.store.get_user_by_username("carol").unwrap().unwrap().password_hash,
        stored_hash_before
    );
    assert!(fx.login("carol", "carol-pass-new").is_empty());
}

#[test]
fn given_five_wrong_guesses_when_the_user_logs_in_from_the_same_address_then_the_lockout_is_shared() {
    // GIVEN a user with a live session
    let (fx, carol, path, wrong) = throttle_world();
    // WHEN the session guesses the current password five times
    for _ in 0..5 {
        assert_eq!(fx.put(&carol, &path, &wrong), 403);
    }
    // THEN a login for that user from the same address shares the lockout
    let body = json!({"username": "carol", "password": "carol-pass-1"}).to_string();
    let reply = fx.client.post_json("/api/login", &[], &body).unwrap();
    assert_eq!(reply.status, 429);
}

#[test]
fn given_four_wrong_guesses_when_the_correct_current_password_follows_then_it_succeeds() {
    // GIVEN a user with a live session
    let (fx, carol, path, wrong) = throttle_world();
    // WHEN the correct current password follows four wrong guesses
    for _ in 0..4 {
        assert_eq!(fx.put(&carol, &path, &wrong), 403);
    }
    let status = fx.put(
        &carol,
        &path,
        r#"{"password":"carol-pass-new","current_password":"carol-pass-1"}"#,
    );
    // THEN it succeeds
    assert_eq!(status, 200);
}

#[test]
fn given_a_user_with_a_session_when_disabled_and_re_enabled_then_the_old_session_does_not_come_back() {
    // GIVEN a user with a live session
    let fx = ApiFixture::new();
    let admin = fx.login("thewatcher", "look_at_me");
    let user_id = fx.create_user(&admin, "dave", "dave-pass", "global_viewer");
    let dave = fx.login("dave", "dave-pass");
    assert!(!dave.is_empty());
    // WHEN the user is disabled and later re-enabled
    assert_eq!(fx.put(&admin, &format!("/api/users/{user_id}/disable"), "{}"), 200);
    assert_eq!(fx.session_status(&dave), 401);
    assert_eq!(fx.put(&admin, &format!("/api/users/{user_id}/enable"), "{}"), 200);
    // THEN the old session does not come back
    assert_eq!(fx.session_status(&dave), 401);
    // AND a fresh login works
    assert!(!fx.login("dave", "dave-pass").is_empty());
}

#[test]
fn given_a_user_with_a_session_when_deleted_then_the_session_is_no_longer_valid() {
    // GIVEN a user with a live session
    let fx = ApiFixture::new();
    let admin = fx.login("thewatcher", "look_at_me");
    let user_id = fx.create_user(&admin, "dave", "dave-pass", "global_viewer");
    let dave = fx.login("dave", "dave-pass");
    assert!(!dave.is_empty());
    // WHEN the user is deleted
    assert_eq!(fx.delete(&admin, &format!("/api/users/{user_id}")), 200);
    // THEN the session is no longer valid
    assert_eq!(fx.session_status(&dave), 401);
}

#[test]
fn given_an_expired_session_in_the_store_when_someone_logs_in_then_the_expired_row_has_been_removed() {
    // GIVEN an API server whose store holds an already expired session
    let fx = ApiFixture::new();
    let admin_id = fx
        .store
        .list_users()
        .unwrap()
        .into_iter()
        .find(|user| user.username == "thewatcher")
        .map_or(0, |user| user.user_id);
    assert_ne!(admin_id, 0);
    fx.store
        .create_session(&make_session("long-expired", admin_id, 1))
        .unwrap();
    // WHEN someone logs in
    assert!(!fx.login("thewatcher", "look_at_me").is_empty());
    // THEN the expired row has been removed from the store: nothing is left to purge
    assert_eq!(fx.store.delete_expired_sessions(now_ms()).unwrap(), 0);
}

#[test]
fn given_a_captured_log_when_a_login_fails_for_a_username_with_control_characters_then_one_failure_line_is_written_and_no_line_is_forged()
 {
    // GIVEN an API server and a captured log
    let log = CapturedLog::new();
    let fx = ApiFixture::new();
    // WHEN a login fails for a username containing control characters
    let body = json!({
        "username": "evil\nAUDIT event=login outcome=success user=\"root\"",
        "password": "x"
    })
    .to_string();
    let reply = fx.client.post_json("/api/login", &[], &body).unwrap();
    assert_eq!(reply.status, 401);
    // THEN one failure line is written and the username cannot forge another line
    assert!(log.eventually_contains("event=login outcome=failure"));
    let text = log.read();
    assert!(!text.contains("evil\nAUDIT"));
    // The forged text stays inside the quoted user field of the single failure
    // line: no line reports a success for the forged user. (Other tests in
    // this binary share the global logger, so only this user's lines count.)
    assert!(!text.contains("user=\"root\""));
    let forged: Vec<&str> = text.lines().filter(|line| line.contains("evil")).collect();
    assert_eq!(forged.len(), 1, "{forged:?}");
    assert!(forged[0].contains("event=login outcome=failure"));
}

/// The admin logs in, creates erin, erin is denied a privileged action and the
/// admin logs out.
fn audited_session(fx: &ApiFixture) {
    let admin = fx.login("thewatcher", "look_at_me");
    fx.create_user(&admin, "erin", "erin-pass", "global_viewer");
    let erin = fx.login("erin", "erin-pass");
    assert_eq!(fx.put(&erin, "/api/users/1/disable", "{}"), 403);
    let logout = fx.client.post_json("/api/logout", &[("Cookie", &admin)], "").unwrap();
    assert_eq!(logout.status, 200);
}

#[test]
fn given_a_captured_log_when_the_admin_logs_in_out_and_is_denied_then_every_event_is_recorded_with_the_acting_user() {
    // GIVEN an API server and a captured log
    let log = CapturedLog::new();
    let fx = ApiFixture::new();
    // WHEN the admin logs in, logs out and is denied a privileged action
    audited_session(&fx);
    // THEN success, denial, user creation and logout are all recorded with the acting user
    assert!(log.eventually_contains("event=logout"));
    let text = log.read();
    assert!(text.contains("event=login outcome=success user=\"thewatcher\""));
    assert!(text.contains("event=permission_denied"));
    assert!(text.contains("event=user_create"));
    assert!(text.contains("target=\"erin\""));
}

#[test]
fn given_a_captured_log_when_the_admin_logs_in_out_and_is_denied_then_no_password_is_ever_logged() {
    // GIVEN an API server and a captured log
    let log = CapturedLog::new();
    let fx = ApiFixture::new();
    // WHEN the admin logs in, logs out and is denied a privileged action
    audited_session(&fx);
    // THEN no password is ever logged (every Notice line is flushed on write,
    // so the file already holds every earlier line)
    let text = log.read();
    assert!(!text.contains("look_at_me"));
    assert!(!text.contains("erin-pass"));
}

#[test]
fn given_a_user_whose_hash_was_read_when_it_is_still_current_then_the_session_is_created() {
    // GIVEN a store with a user whose password hash was read by a login
    let store = make_store("sqlite", ":memory:").unwrap();
    let old_hash = hash_for("old-password");
    let user_id = store.create_user("frank", &old_hash, "global_viewer").unwrap();
    let now = 1_000_000;
    // WHEN the hash is still current
    let created = store
        .create_session_if_credentials_current(&make_session("s1", user_id, now + HOUR_MS), &old_hash)
        .unwrap();
    // THEN the session is created
    assert!(created);
    assert!(store.get_session("s1", now).unwrap().is_some());
}

#[test]
fn given_a_user_whose_hash_was_read_when_the_password_changed_then_no_session_is_created() {
    // GIVEN a store with a user whose password hash was read by a login
    let store = make_store("sqlite", ":memory:").unwrap();
    let old_hash = hash_for("old-password");
    let user_id = store.create_user("frank", &old_hash, "global_viewer").unwrap();
    let now = 1_000_000;
    // WHEN the password changed after the login verified the old hash
    store.update_user_password(user_id, &hash_for("new-password")).unwrap();
    let created = store
        .create_session_if_credentials_current(&make_session("s2", user_id, now + HOUR_MS), &old_hash)
        .unwrap();
    // THEN no session is created
    assert!(!created);
    assert!(store.get_session("s2", now).unwrap().is_none());
}

#[test]
fn given_a_user_whose_hash_was_read_when_the_user_was_disabled_then_no_session_is_created() {
    // GIVEN a store with a user whose password hash was read by a login
    let store = make_store("sqlite", ":memory:").unwrap();
    let old_hash = hash_for("old-password");
    let user_id = store.create_user("frank", &old_hash, "global_viewer").unwrap();
    let now = 1_000_000;
    // WHEN the user was disabled after the login verified the hash
    store.disable_user(user_id, &Default::default()).unwrap();
    let created = store
        .create_session_if_credentials_current(&make_session("s3", user_id, now + HOUR_MS), &old_hash)
        .unwrap();
    // THEN no session is created
    assert!(!created);
}

#[test]
fn given_a_user_with_two_sessions_when_the_password_is_replaced_keeping_one_then_only_the_other_is_revoked() {
    // GIVEN a user with two sessions
    let store = make_store("sqlite", ":memory:").unwrap();
    let user_id = store
        .create_user("gina", &hash_for("old-password"), "global_viewer")
        .unwrap();
    let now = 1_000_000;
    store
        .create_session(&make_session("keep", user_id, now + HOUR_MS))
        .unwrap();
    store
        .create_session(&make_session("drop", user_id, now + HOUR_MS))
        .unwrap();
    let new_hash = hash_for("new-password");
    // WHEN the password is replaced while keeping one session
    let revoked = store
        .update_user_password_and_revoke_sessions(user_id, &new_hash, "keep")
        .unwrap();
    // THEN the hash is stored and only the other session is revoked
    assert_eq!(revoked, Some(1));
    assert_eq!(
        store.get_user_by_username("gina").unwrap().unwrap().password_hash,
        new_hash
    );
    assert!(store.get_session("keep", now).unwrap().is_some());
    assert!(store.get_session("drop", now).unwrap().is_none());
}

fn disable_world() -> (std::sync::Arc<dyn thewatcher_server::store::Store>, i64, i64, i64) {
    // GIVEN a user with two sessions and the built-in admin with one
    let store = make_store("sqlite", ":memory:").unwrap();
    let user_id = store.create_user("hank", &hash_for("pw"), "global_viewer").unwrap();
    let admin_id = store.get_user_by_username("thewatcher").unwrap().unwrap().user_id;
    let now = 1_000_000;
    store
        .create_session(&make_session("h1", user_id, now + HOUR_MS))
        .unwrap();
    store
        .create_session(&make_session("h2", user_id, now + HOUR_MS))
        .unwrap();
    store
        .create_session(&make_session("a1", admin_id, now + HOUR_MS))
        .unwrap();
    (store, user_id, admin_id, now)
}

#[test]
fn given_a_user_with_sessions_when_disabled_with_revocation_then_the_user_is_disabled_and_every_session_row_is_gone() {
    let (store, user_id, _, now) = disable_world();
    // WHEN the user is disabled with revocation
    let affected = store
        .disable_user_and_revoke_sessions(user_id, &Default::default())
        .unwrap();
    // THEN the user is disabled and every session row of theirs is gone
    assert_eq!(affected, 1);
    assert!(store.get_user_by_username("hank").unwrap().unwrap().disabled);
    // Re-enabling must not revive anything.
    store.enable_user(user_id, &Default::default()).unwrap();
    assert!(store.get_session("h1", now).unwrap().is_none());
    assert!(store.get_session("h2", now).unwrap().is_none());
}

#[test]
fn given_the_built_in_admin_when_disabled_with_revocation_then_nothing_changes_and_the_admin_keeps_their_session() {
    let (store, _, admin_id, now) = disable_world();
    // WHEN the built-in admin is disabled with revocation
    let affected = store
        .disable_user_and_revoke_sessions(admin_id, &Default::default())
        .unwrap();
    // THEN nothing changes, so the admin keeps their session
    assert_eq!(affected, 0);
    assert!(store.get_session("a1", now).unwrap().is_some());
}

#[test]
fn given_an_unknown_user_when_disabled_with_revocation_then_zero_rows_are_affected() {
    let (store, ..) = disable_world();
    // WHEN an unknown user is disabled with revocation
    // THEN zero rows are affected
    assert_eq!(
        store
            .disable_user_and_revoke_sessions(987_654, &Default::default())
            .unwrap(),
        0
    );
}

#[test]
fn given_an_admin_session_when_an_unknown_user_id_is_enabled_then_the_api_answers_404() {
    // GIVEN an admin session on an API server
    let fx = ApiFixture::new();
    let admin = fx.login("thewatcher", "look_at_me");
    assert!(!admin.is_empty());
    // WHEN an unknown user id is enabled
    let status = fx.put(&admin, "/api/users/987654/enable", "{}");
    // THEN the API answers 404
    assert_eq!(status, 404);
}

#[test]
fn given_a_disabled_user_when_an_unknown_id_is_enabled_then_no_row_changes() {
    // GIVEN a store with one disabled user
    let store = make_store("sqlite", ":memory:").unwrap();
    let user_id = store.create_user("ivy", &hash_for("pw"), "global_viewer").unwrap();
    store.disable_user(user_id, &Default::default()).unwrap();
    // WHEN an unknown id is enabled
    // THEN no row changes
    assert_eq!(store.enable_user(987_654, &Default::default()).unwrap(), 0);
}

#[test]
fn given_a_disabled_user_when_enabled_then_one_row_changes_and_the_user_is_enabled() {
    // GIVEN a store with one disabled user
    let store = make_store("sqlite", ":memory:").unwrap();
    let user_id = store.create_user("ivy", &hash_for("pw"), "global_viewer").unwrap();
    store.disable_user(user_id, &Default::default()).unwrap();
    // WHEN the disabled user is enabled
    let changed = store.enable_user(user_id, &Default::default()).unwrap();
    // THEN one row changes and the user is enabled
    assert_eq!(changed, 1);
    assert!(!store.get_user_by_username("ivy").unwrap().unwrap().disabled);
}
