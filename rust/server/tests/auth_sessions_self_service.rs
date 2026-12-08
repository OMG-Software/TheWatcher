//! Self-service password changes, enabling users and the audit of failed
//! password changes (port of the second half of
//! `server_tests/auth_sessions_test.cpp`, from "A username containing a NUL
//! byte" to the end).

mod support;

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use serde_json::json;
use support::api::{ApiFixture, now_ms};
use thewatcher::log_settings::LogLevel;
use thewatcher_server::sodium;
use thewatcher_server::store::{PasswordChangeStatus, SessionRecord, Store, UserScope, make_store};

const HOUR_MS: i64 = 60 * 60 * 1000;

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

fn unrestricted() -> UserScope {
    UserScope::default()
}

fn fixed_clock(ms: i64) -> impl Fn() -> i64 + Sync {
    move || ms
}

/// Reads `first` once and `later` on every read after that, so a store that
/// reads the clock only once never sees `later`.
fn clock_reaching(first: i64, later: i64) -> impl Fn() -> i64 + Sync {
    let read_before = AtomicBool::new(false);
    move || {
        if read_before.swap(true, Ordering::SeqCst) {
            later
        } else {
            first
        }
    }
}

/// Serialises the tests that capture the process-wide log.
static LOG_LOCK: Mutex<()> = Mutex::new(());

/// Redirects the process-wide log file to a scratch file for the lifetime of
/// the object so audit lines can be read back.
struct CapturedLog {
    path: PathBuf,
    settle_count: std::cell::Cell<u32>,
    _dir: tempfile::TempDir,
    _guard: MutexGuard<'static, ()>,
}

impl CapturedLog {
    fn new() -> Self {
        let guard = LOG_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.log");
        let logger = thewatcher::logging::install();
        logger.set_file_level(LogLevel::Notice);
        logger.set_log_file_path(&path).unwrap();
        Self {
            path,
            settle_count: std::cell::Cell::new(0),
            _dir: dir,
            _guard: guard,
        }
    }

    fn read(&self) -> String {
        std::fs::read_to_string(&self.path).unwrap_or_default()
    }

    /// Writes a marker and checks it arrived: entries at notice and above are
    /// written synchronously, so everything logged earlier is in the file too.
    fn settle(&self) {
        self.settle_count.set(self.settle_count.get() + 1);
        let marker = format!("test-settle-marker-{}", self.settle_count.get());
        thewatcher::logging::install().write(LogLevel::Notice, "settle", &marker);
        assert!(self.read().contains(&marker));
    }
}

// ── NUL bytes ────────────────────────────────────────────────────────────────

#[test]
fn given_logins_naming_the_admin_with_a_nul_byte_when_sent_with_the_right_password_then_every_one_is_a_bad_request_and_the_account_stays_usable()
 {
    // GIVEN an API server whose admin account is thewatcher
    let fx = ApiFixture::new();
    let admin = fx.login("thewatcher", "look_at_me");
    assert!(!admin.is_empty());

    // WHEN logins name the admin with a NUL byte and a different suffix each time
    let mut statuses = Vec::new();
    for i in 0..12 {
        let name = format!("thewatcher\0{i}");
        let body = json!({ "username": name, "password": "look_at_me" }).to_string();
        let reply = fx.client.post_json("/api/login", &[], &body).unwrap();
        statuses.push(reply.status);
        assert!(reply.header("Set-Cookie").is_empty());
    }

    // THEN every one is refused as a bad request, never reaching the account or the throttle
    assert!(statuses.iter().all(|status| *status == 400));
    assert!(!fx.login("thewatcher", "look_at_me").is_empty());
}

#[test]
fn given_an_admin_when_a_user_is_created_with_a_nul_byte_in_the_name_then_it_is_rejected_and_no_account_exists() {
    // GIVEN an API server whose admin account is thewatcher
    let fx = ApiFixture::new();
    let admin = fx.login("thewatcher", "look_at_me");

    // WHEN a user is created with a NUL byte in the name
    let body = json!({ "username": "evil\0x", "password": "pw-123456", "role": "global_viewer" }).to_string();
    let reply = fx.client.post_json("/api/users", &[("Cookie", &admin)], &body).unwrap();

    // THEN it is rejected and no account exists
    assert_eq!(reply.status, 400);
    assert!(fx.store.get_user_by_username("evil").unwrap().is_none());
}

// ── The store applies a self-service change only to the verified hash ───────

struct Gina {
    store: Arc<dyn Store>,
    user_id: i64,
    old_hash: String,
    expires: i64,
}

fn gina() -> Gina {
    // GIVEN a store with a user who has two sessions
    let store = make_store("sqlite", ":memory:").unwrap();
    let old_hash = hash_for("old-password");
    let user_id = store.create_user("gina", &old_hash, "global_viewer").unwrap();
    let expires = now_ms() + HOUR_MS;
    store.create_session(&make_session("gina-1", user_id, expires)).unwrap();
    store.create_session(&make_session("gina-2", user_id, expires)).unwrap();
    Gina {
        store,
        user_id,
        old_hash,
        expires,
    }
}

impl Gina {
    fn change(&self, clock: &(dyn Fn() -> i64 + Sync)) -> thewatcher_server::store::PasswordChangeResult {
        self.store
            .update_user_password_if_current_and_revoke_sessions(
                self.user_id,
                &self.old_hash,
                "new-hash",
                "gina-1",
                clock,
            )
            .unwrap()
    }

    fn stored_hash(&self) -> String {
        self.store.get_user_by_username("gina").unwrap().unwrap().password_hash
    }

    fn has_session(&self, token: &str) -> bool {
        self.store.get_session(token, now_ms()).unwrap().is_some()
    }
}

#[test]
fn given_the_hash_that_is_still_stored_when_the_change_names_it_then_the_password_changes_and_the_other_session_is_revoked()
 {
    let g = gina();
    // WHEN the change names the hash that is still stored
    let result = g.change(&now_ms);
    // THEN the password changes and the other session is revoked
    assert_eq!(result.status, PasswordChangeStatus::Changed);
    assert_eq!(result.revoked, 1);
    assert_eq!(g.stored_hash(), "new-hash");
    assert!(g.has_session("gina-1"));
    assert!(!g.has_session("gina-2"));
}

#[test]
fn given_a_hash_replaced_after_verification_when_the_change_runs_then_the_reset_stays_and_no_session_is_revoked() {
    let g = gina();
    // WHEN the stored hash was replaced after it was verified
    g.store.update_user_password(g.user_id, "reset-by-admin").unwrap();
    let result = g.change(&now_ms);
    // THEN nothing changes: the reset stays and no session is revoked
    assert_eq!(result.status, PasswordChangeStatus::PasswordChanged);
    assert_eq!(result.revoked, 0);
    assert_eq!(g.stored_hash(), "reset-by-admin");
    assert!(g.has_session("gina-1"));
    assert!(g.has_session("gina-2"));
}

#[test]
fn given_a_user_disabled_with_sessions_revoked_after_verification_when_the_change_runs_then_the_session_ended() {
    let g = gina();
    // WHEN the user was disabled, and their sessions revoked, after the password was verified
    assert_eq!(
        g.store
            .disable_user_and_revoke_sessions(g.user_id, &unrestricted())
            .unwrap(),
        1
    );
    let result = g.change(&now_ms);
    // THEN nothing changes and the store reports that the session ended
    assert_eq!(result.status, PasswordChangeStatus::SessionEnded);
    assert_eq!(result.revoked, 0);
    assert_eq!(g.stored_hash(), g.old_hash);
}

#[test]
fn given_a_user_disabled_and_enabled_again_after_verification_when_the_change_runs_then_the_session_ended() {
    let g = gina();
    // WHEN the user was disabled and enabled again after the password was verified
    assert_eq!(
        g.store
            .disable_user_and_revoke_sessions(g.user_id, &unrestricted())
            .unwrap(),
        1
    );
    assert!(
        g.store
            .enable_user_and_revoke_sessions(g.user_id, &unrestricted())
            .unwrap()
            .is_some()
    );
    let result = g.change(&now_ms);
    // THEN nothing changes: the session that verified the password is gone
    assert_eq!(result.status, PasswordChangeStatus::SessionEnded);
    assert_eq!(result.revoked, 0);
    assert_eq!(g.stored_hash(), g.old_hash);
}

#[test]
fn given_a_user_disabled_without_revoking_when_the_change_runs_then_nothing_changes_while_disabled() {
    let g = gina();
    // WHEN the user was disabled without their sessions being revoked
    assert_eq!(g.store.disable_user(g.user_id, &unrestricted()).unwrap(), 1);
    let result = g.change(&now_ms);
    // THEN nothing changes or is revoked while the user is disabled
    assert_eq!(result.status, PasswordChangeStatus::SessionEnded);
    assert_eq!(result.revoked, 0);
    assert_eq!(g.stored_hash(), g.old_hash);
    // Re-enabled without a revoke, both sessions are still there.
    assert_eq!(g.store.enable_user(g.user_id, &unrestricted()).unwrap(), 1);
    assert!(g.has_session("gina-1"));
    assert!(g.has_session("gina-2"));
}

#[test]
fn given_the_callers_session_ended_after_verification_when_the_change_runs_then_nothing_changes_and_the_other_session_is_kept()
 {
    let g = gina();
    // WHEN the caller's session ended after the password was verified
    g.store.delete_session("gina-1").unwrap();
    let result = g.change(&now_ms);
    // THEN nothing changes and the user's other session is kept
    assert_eq!(result.status, PasswordChangeStatus::SessionEnded);
    assert_eq!(result.revoked, 0);
    assert_eq!(g.stored_hash(), g.old_hash);
    assert!(g.has_session("gina-2"));
}

#[test]
fn given_the_callers_session_expired_before_it_was_purged_when_the_change_runs_then_the_session_ended() {
    let g = gina();
    // WHEN the caller's session expired after the password was verified, before it was purged
    // (At `expires` the session is no longer valid, although its row is still there.)
    let result = g.change(&fixed_clock(g.expires));
    // THEN nothing changes and the store reports that the session ended
    assert_eq!(result.status, PasswordChangeStatus::SessionEnded);
    assert_eq!(result.revoked, 0);
    assert_eq!(g.stored_hash(), g.old_hash);
    assert!(g.has_session("gina-2"));
}

#[test]
fn given_a_session_expiring_after_the_first_clock_read_when_the_change_runs_then_nothing_commits() {
    let g = gina();
    // WHEN the caller's session expires after the change first reads the clock, before it commits
    // (The first reading is the last instant the session is valid; every later one is the expiry.)
    let result = g.change(&clock_reaching(g.expires - 1, g.expires));
    // THEN nothing changes or is revoked and the store reports that the session ended
    assert_eq!(result.status, PasswordChangeStatus::SessionEnded);
    assert_eq!(result.revoked, 0);
    assert_eq!(g.stored_hash(), g.old_hash);
    assert!(g.has_session("gina-2"));
}

#[test]
fn given_no_such_user_when_the_change_runs_then_the_store_reports_user_not_found() {
    let g = gina();
    // WHEN the user does not exist
    let result = g
        .store
        .update_user_password_if_current_and_revoke_sessions(987_654, &g.old_hash, "x", "gina-1", &now_ms)
        .unwrap();
    // THEN the store reports it
    assert_eq!(result.status, PasswordChangeStatus::UserNotFound);
}

// ── An admin reset between verification and update ──────────────────────────

#[test]
fn given_an_admin_reset_landing_mid_request_when_the_change_is_submitted_then_it_is_a_409_and_the_reset_stands() {
    // GIVEN a user who sends the correct current password while an admin reset lands mid-request
    let log = CapturedLog::new();
    let store = make_store("sqlite", ":memory:").unwrap();
    let armed = Arc::new(AtomicBool::new(false));
    let reset_hash = Arc::new(Mutex::new(String::new()));
    let carol_id = Arc::new(AtomicI64::new(0));
    let fx = {
        let (armed, reset_hash, carol_id, store) = (
            Arc::clone(&armed),
            Arc::clone(&reset_hash),
            Arc::clone(&carol_id),
            Arc::clone(&store),
        );
        ApiFixture::with_store(Arc::clone(&store), move |api| {
            // The same store call the admin reset route makes: new hash, and
            // every session of the user revoked, in one transaction.
            api.set_password_change_test_hook(Some(Arc::new(move |user_id| {
                if armed.load(Ordering::SeqCst) && user_id == carol_id.load(Ordering::SeqCst) {
                    let hash = reset_hash.lock().unwrap_or_else(|p| p.into_inner()).clone();
                    let _ = store.update_user_password_and_revoke_sessions(user_id, &hash, "");
                }
            })));
        })
    };
    let admin = fx.login("thewatcher", "look_at_me");
    let id = fx.create_user(&admin, "carol", "carol-pass-1", "global_viewer");
    carol_id.store(id, Ordering::SeqCst);
    let carol_a = fx.login("carol", "carol-pass-1");
    let carol_b = fx.login("carol", "carol-pass-1");
    let admin_chosen = hash_for("admin-chosen");
    *reset_hash.lock().unwrap_or_else(|p| p.into_inner()) = admin_chosen.clone();
    armed.store(true, Ordering::SeqCst);

    // WHEN the change is submitted
    let reply = fx
        .client
        .put_json(
            &format!("/api/users/{id}/password"),
            &[("Cookie", &carol_a)],
            r#"{"password":"carol-pass-new","current_password":"carol-pass-1"}"#,
        )
        .unwrap();

    // THEN it is refused with 409, the admin hash stays and the reset's revocation stands
    // (409, not 401: the hash changed, which says more than the ended session.)
    assert_eq!(reply.status, 409);
    assert_eq!(
        fx.store.get_user_by_username("carol").unwrap().unwrap().password_hash,
        admin_chosen
    );
    assert_eq!(fx.session_status(&carol_a), 401);
    assert_eq!(fx.session_status(&carol_b), 401);
    // AND no success is audited
    log.settle();
    assert!(!log.read().contains("event=password_change outcome=success"));
}

// ── A disable or an ended session between verification and update ──────────

/// What the hook does in the window: 0 nothing, 1 disable, 2 disable and
/// enable again (each the store call the matching admin route makes), 3 let
/// the requesting session expire (its row stays, not yet purged).
struct Hank {
    fx: ApiFixture,
    interference: Arc<AtomicU8>,
    id: i64,
    cookie: String,
    old_hash: String,
    log: CapturedLog,
}

fn hank() -> Hank {
    let log = CapturedLog::new();
    let store = make_store("sqlite", ":memory:").unwrap();
    let interference = Arc::new(AtomicU8::new(0));
    let hank_id = Arc::new(AtomicI64::new(0));
    let hank_token = Arc::new(Mutex::new(String::new()));
    let fx = {
        let (interference, hank_id, hank_token, store) = (
            Arc::clone(&interference),
            Arc::clone(&hank_id),
            Arc::clone(&hank_token),
            Arc::clone(&store),
        );
        ApiFixture::with_store(Arc::clone(&store), move |api| {
            api.set_password_change_test_hook(Some(Arc::new(move |user_id| {
                if user_id != hank_id.load(Ordering::SeqCst) {
                    return;
                }
                let mode = interference.load(Ordering::SeqCst);
                if mode == 1 || mode == 2 {
                    let _ = store.disable_user_and_revoke_sessions(user_id, &unrestricted());
                }
                if mode == 2 {
                    let _ = store.enable_user_and_revoke_sessions(user_id, &unrestricted());
                }
                if mode == 3 {
                    let token = hank_token.lock().unwrap_or_else(|p| p.into_inner()).clone();
                    let _ = store.delete_session(&token);
                    let _ = store.create_session(&make_session(&token, user_id, now_ms() - 1));
                }
            })));
        })
    };
    let admin = fx.login("thewatcher", "look_at_me");
    let id = fx.create_user(&admin, "hank", "hank-pass-1", "global_viewer");
    hank_id.store(id, Ordering::SeqCst);
    let cookie = fx.login("hank", "hank-pass-1");
    assert!(!cookie.is_empty());
    *hank_token.lock().unwrap_or_else(|p| p.into_inner()) = cookie[cookie.find('=').unwrap() + 1..].to_string();
    let old_hash = fx.store.get_user_by_username("hank").unwrap().unwrap().password_hash;
    Hank {
        fx,
        interference,
        id,
        cookie,
        old_hash,
        log,
    }
}

impl Hank {
    fn change_password(&self) -> u16 {
        self.fx
            .client
            .put_json(
                &format!("/api/users/{}/password", self.id),
                &[("Cookie", &self.cookie)],
                r#"{"password":"hank-pass-new","current_password":"hank-pass-1"}"#,
            )
            .unwrap()
            .status
    }

    fn stored_hash(&self) -> String {
        self.fx
            .store
            .get_user_by_username("hank")
            .unwrap()
            .unwrap()
            .password_hash
    }
}

#[test]
fn given_the_account_disabled_mid_request_when_the_change_is_sent_then_it_is_a_401_and_the_hash_is_unchanged() {
    // GIVEN a user who sends the correct current password while an admin acts on the account mid-request
    let h = hank();
    // WHEN the account is disabled in that window
    h.interference.store(1, Ordering::SeqCst);
    let status = h.change_password();
    // THEN the change is refused with 401 and the stored hash is unchanged
    assert_eq!(status, 401);
    assert_eq!(h.stored_hash(), h.old_hash);
}

#[test]
fn given_the_account_disabled_mid_request_when_the_change_is_sent_then_the_refusal_is_audited_and_no_success_is() {
    // GIVEN a user who sends the correct current password while an admin acts on the account mid-request
    let h = hank();
    // WHEN the account is disabled in that window
    h.interference.store(1, Ordering::SeqCst);
    h.change_password();
    // THEN the refusal is audited and no success is
    h.log.settle();
    let text = h.log.read();
    assert!(text.contains("event=password_change outcome=session_ended"));
    assert!(!text.contains("event=password_change outcome=success"));
}

#[test]
fn given_the_account_disabled_and_enabled_mid_request_when_the_change_is_sent_then_it_is_a_401_and_only_the_old_password_works()
 {
    // GIVEN a user who sends the correct current password while an admin acts on the account mid-request
    let h = hank();
    // WHEN the account is disabled and enabled again in that window
    h.interference.store(2, Ordering::SeqCst);
    let status = h.change_password();
    // THEN the change is refused with 401: the old password still signs in and the new one does not
    assert_eq!(status, 401);
    assert_eq!(h.stored_hash(), h.old_hash);
    assert_eq!(h.fx.session_status(&h.cookie), 401);
    assert!(!h.fx.login("hank", "hank-pass-1").is_empty());
    assert!(h.fx.login("hank", "hank-pass-new").is_empty());
}

#[test]
fn given_the_requesting_session_expiring_mid_request_when_the_change_is_sent_then_it_is_a_401_and_only_the_old_password_works()
 {
    // GIVEN a user who sends the correct current password while an admin acts on the account mid-request
    let h = hank();
    // WHEN the session that sent the change expires in that window
    h.interference.store(3, Ordering::SeqCst);
    let status = h.change_password();
    // THEN the change is refused with 401: the old password still signs in and the new one does not
    assert_eq!(status, 401);
    assert_eq!(h.stored_hash(), h.old_hash);
    assert!(!h.fx.login("hank", "hank-pass-1").is_empty());
    assert!(h.fx.login("hank", "hank-pass-new").is_empty());
}

#[test]
fn given_nothing_happening_to_the_account_when_the_change_is_sent_then_it_succeeds_and_the_session_is_kept() {
    // GIVEN a user who sends the correct current password
    let h = hank();
    // WHEN nothing happens to the account in that window
    let status = h.change_password();
    // THEN the change succeeds and the session that made it is kept
    assert_eq!(status, 200);
    assert_eq!(h.fx.session_status(&h.cookie), 200);
    assert!(!h.fx.login("hank", "hank-pass-new").is_empty());
}

// ── Enabling a user ──────────────────────────────────────────────────────────

struct Dora {
    store: Arc<dyn Store>,
    disabled: i64,
    enabled: i64,
    expires: i64,
}

fn dora() -> Dora {
    // GIVEN a store with a disabled user holding a leftover session and an enabled user holding a session
    let store = make_store("sqlite", ":memory:").unwrap();
    let disabled = store.create_user("dora", &hash_for("pw"), "global_viewer").unwrap();
    let enabled = store.create_user("eli", &hash_for("pw"), "global_viewer").unwrap();
    let expires = now_ms() + HOUR_MS;
    store.disable_user(disabled, &unrestricted()).unwrap();
    store
        .create_session(&make_session("dora-old", disabled, expires))
        .unwrap();
    store.create_session(&make_session("eli-1", enabled, expires)).unwrap();
    Dora {
        store,
        disabled,
        enabled,
        expires,
    }
}

#[test]
fn given_a_disabled_user_with_a_leftover_session_when_enabled_then_the_user_is_enabled_and_the_session_is_gone() {
    let d = dora();
    // WHEN the disabled user is enabled
    let revoked = d
        .store
        .enable_user_and_revoke_sessions(d.disabled, &unrestricted())
        .unwrap();
    // THEN the user is enabled and the leftover session is gone
    assert_eq!(revoked, Some(1));
    assert!(!d.store.get_user_by_username("dora").unwrap().unwrap().disabled);
    assert!(d.store.get_session("dora-old", now_ms()).unwrap().is_none());
}

#[test]
fn given_an_enabled_user_when_the_enable_is_retried_after_a_new_session_then_the_retry_succeeds_and_the_session_survives()
 {
    let d = dora();
    d.store
        .enable_user_and_revoke_sessions(d.disabled, &unrestricted())
        .unwrap();
    // WHEN a session is created and the enable is retried
    d.store
        .create_session(&make_session("dora-new", d.disabled, d.expires))
        .unwrap();
    let retry = d
        .store
        .enable_user_and_revoke_sessions(d.disabled, &unrestricted())
        .unwrap();
    // THEN the retry succeeds and the new session survives
    assert_eq!(retry, Some(0));
    assert!(d.store.get_session("dora-new", now_ms()).unwrap().is_some());
}

#[test]
fn given_an_already_enabled_user_when_enabled_then_it_succeeds_without_revoking_anything() {
    let d = dora();
    // WHEN an already enabled user is enabled
    let revoked = d
        .store
        .enable_user_and_revoke_sessions(d.enabled, &unrestricted())
        .unwrap();
    // THEN it succeeds without revoking anything
    assert_eq!(revoked, Some(0));
    assert!(d.store.get_session("eli-1", now_ms()).unwrap().is_some());
}

#[test]
fn given_an_unknown_user_when_enabled_then_the_store_reports_no_such_user() {
    let d = dora();
    // WHEN an unknown user is enabled
    // THEN the store reports no such user
    assert_eq!(
        d.store
            .enable_user_and_revoke_sessions(987_654, &unrestricted())
            .unwrap(),
        None
    );
}

#[test]
fn given_a_disabled_user_the_admin_enables_when_the_enable_is_repeated_over_http_then_it_succeeds_and_the_session_survives()
 {
    // GIVEN a disabled user the admin enables, who then signs in
    let fx = ApiFixture::new();
    let admin = fx.login("thewatcher", "look_at_me");
    let user_id = fx.create_user(&admin, "carol", "carol-pass-1", "global_viewer");
    let path = format!("/api/users/{user_id}");
    assert_eq!(fx.put(&admin, &format!("{path}/disable"), ""), 200);
    assert_eq!(fx.put(&admin, &format!("{path}/enable"), ""), 200);
    let carol = fx.login("carol", "carol-pass-1");
    assert!(!carol.is_empty());

    // WHEN the admin repeats the enable
    let status = fx.put(&admin, &format!("{path}/enable"), "");

    // THEN it still succeeds and the session created after the first enable survives
    assert_eq!(status, 200);
    assert_eq!(fx.session_status(&carol), 200);
}

// ── Audit of a failed password change ───────────────────────────────────────

#[test]
fn given_a_wrong_current_password_when_sent_then_only_the_password_change_failure_is_audited() {
    // GIVEN a user and a captured audit log
    let log = CapturedLog::new();
    let fx = ApiFixture::new();
    let admin = fx.login("thewatcher", "look_at_me");
    let carol_id = fx.create_user(&admin, "carol", "carol-pass-1", "global_viewer");
    let carol = fx.login("carol", "carol-pass-1");

    // WHEN the user sends a wrong current password
    let status = fx.put(
        &carol,
        &format!("/api/users/{carol_id}/password"),
        r#"{"password":"carol-pass-new","current_password":"wrong"}"#,
    );
    assert_eq!(status, 403);
    log.settle();

    // THEN only the password_change failure line is written, not a permission denial
    let text = log.read();
    assert!(text.contains("event=password_change outcome=failure"));
    assert!(!text.contains("event=permission_denied"));
}

#[test]
fn given_a_user_when_they_change_the_admin_password_then_the_authorization_denial_is_audited() {
    // GIVEN a user and a captured audit log
    let log = CapturedLog::new();
    let fx = ApiFixture::new();
    let admin = fx.login("thewatcher", "look_at_me");
    fx.create_user(&admin, "carol", "carol-pass-1", "global_viewer");
    let carol = fx.login("carol", "carol-pass-1");

    // WHEN the user tries to change the admin password
    let status = fx.put(
        &carol,
        "/api/users/1/password",
        r#"{"password":"x-new-pass","current_password":"x"}"#,
    );
    assert_eq!(status, 403);
    log.settle();

    // THEN the real authorization denial is still audited
    assert!(log.read().contains("event=permission_denied"));
}
