//! Sessions racing password resets, purge spacing and NUL-byte logins
//! (port of `server_tests/auth_sessions_test.cpp`, the scenarios from "Session
//! creation racing a password reset ..." to "A login containing a NUL byte
//! ...").
//!
//! Already covered elsewhere: "make_store wraps every backend in
//! SynchronizedStore" by `given_make_store_when_asked_for_sqlite_then_it_is_a_working_shared_store`
//! in `store_concurrency.rs`.

mod support;

use std::sync::atomic::{AtomicBool, AtomicI32, AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::Duration;

use rusqlite::Connection;
use serde_json::json;
use support::api::{ADMIN_PASSWORD, ApiFixture, GLOBAL_TENANT_ID, Level, now_ms};
use support::timing::eventually;
use thewatcher_server::api::{ApiServer, DEFAULT_LOGIN_IP_WINDOW_MS, DEFAULT_LOGIN_LOCKOUT_MS};
use thewatcher_server::sodium::hash_password;
use thewatcher_server::store::sqlite::SqliteStore;
use thewatcher_server::store::{LockEvent, PasswordChangeStatus, SessionRecord, Store, Synchronized, make_store};
use thewatcher_server::zap::ZapHandler;

const HOUR_MS: i64 = 60 * 60 * 1000;

fn hash_for(password: &str) -> String {
    hash_password(password).unwrap()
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

/// A second connection to the same database file, used to plant a fault
/// trigger the store under test does not know about, to hold SQLite's write
/// lock and to read counts without asking the store. Dropping it rolls back
/// anything open, so a failed assertion never leaves the lock held.
struct SideConnection {
    conn: Connection,
}

impl SideConnection {
    fn open(path: &str) -> Self {
        Self {
            conn: Connection::open(path).unwrap(),
        }
    }

    fn exec(&self, sql: &str) {
        self.conn.execute_batch(sql).unwrap();
    }

    fn scalar(&self, sql: &str) -> i64 {
        self.conn.query_row(sql, [], |row| row.get(0)).unwrap()
    }
}

impl Drop for SideConnection {
    fn drop(&mut self) {
        // Errors mean there was nothing to roll back.
        let _ = self.conn.execute_batch("ROLLBACK;");
    }
}

/// Sets the flag when dropped, so a worker that loops until it is set ends
/// even when an assertion unwinds the scope.
struct StopOnDrop<'a>(&'a AtomicBool);

impl Drop for StopOnDrop<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

fn poll(predicate: impl FnMut() -> bool, timeout: Duration) -> bool {
    eventually(predicate, timeout, Duration::from_millis(2))
}

// ── Session creation racing a password reset ─────────────────────────────────

#[test]
fn given_logins_creating_sessions_while_the_password_is_reset_when_the_threads_finish_then_no_call_failed_and_no_old_credential_session_is_valid()
 {
    // GIVEN a file-backed store shared by many threads and a user whose password is about to change
    let dir = tempfile::TempDir::new().unwrap();
    let path = dir.path().join("race.db").to_string_lossy().into_owned();
    let store = make_store("sqlite", &path, &crate::support::initial_admin_password).unwrap();
    let old_hash = hash_for("old-password");
    let user_id = store
        .create_user(GLOBAL_TENANT_ID, "jack@x.test", &old_hash, Level::Viewer)
        .unwrap()
        .unwrap();
    let new_hash = hash_for("new-password");
    let expires = now_ms() + HOUR_MS;

    const CREATORS: usize = 6;
    const CREATOR_BUDGET: usize = 400; // sessions each creator may attempt
    const IN_FLIGHT: usize = 20; // sessions made before the password is reset
    let created_count = AtomicUsize::new(0);
    let errors = AtomicUsize::new(0);
    let revoke_errors = AtomicUsize::new(0);
    let stop = AtomicBool::new(false);
    let created: Mutex<Vec<String>> = Mutex::new(Vec::new());

    // WHEN logins keep creating sessions while the password is reset
    thread::scope(|scope| {
        let _stop_on_exit = StopOnDrop(&stop);
        for t in 0..CREATORS {
            let (store, old_hash, created_count, errors, stop, created) =
                (&store, &old_hash, &created_count, &errors, &stop, &created);
            scope.spawn(move || {
                for i in 0..CREATOR_BUDGET {
                    if stop.load(Ordering::SeqCst) {
                        break;
                    }
                    let token = format!("tok-{t}-{i}");
                    match store.create_session_if_credentials_current(&make_session(&token, user_id, expires), old_hash)
                    {
                        Ok(true) => {
                            created.lock().unwrap_or_else(PoisonError::into_inner).push(token);
                            created_count.fetch_add(1, Ordering::SeqCst);
                        }
                        Ok(false) => {}
                        Err(_) => {
                            errors.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                }
            });
        }
        // Reset once logins are demonstrably in flight. Generous, because each
        // session is a synced write and a CI runner's disk can take seconds.
        let in_flight = poll(
            || created_count.load(Ordering::SeqCst) >= IN_FLIGHT,
            Duration::from_secs(60),
        );
        assert!(
            in_flight,
            "{} sessions in a minute",
            created_count.load(Ordering::SeqCst)
        );
        // Several resets at once: each is its own transaction, so they must
        // queue behind one another rather than nest on the shared connection.
        thread::scope(|updaters| {
            for _ in 0..3 {
                updaters.spawn(|| {
                    for _ in 0..20 {
                        if store
                            .update_user_password_and_revoke_sessions(user_id, &new_hash, "")
                            .is_err()
                        {
                            revoke_errors.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                });
            }
        });
        // Let a few more attempts hit the new hash before stopping.
        thread::sleep(Duration::from_millis(100));
        stop.store(true, Ordering::SeqCst);
    });

    // THEN no call failed and no session made with the old credentials is still valid
    assert_eq!(errors.load(Ordering::SeqCst), 0);
    assert_eq!(revoke_errors.load(Ordering::SeqCst), 0);
    let now = now_ms();
    for token in created.lock().unwrap_or_else(PoisonError::into_inner).iter() {
        assert!(
            store.get_session(token, now).unwrap().is_none(),
            "{token} is still valid"
        );
    }
}

// ── A login during a failing password reset ──────────────────────────────────

/// What the lock observer saw while the test watched the store.
#[derive(Default)]
struct RollbackObservations {
    observing: AtomicBool,
    reset_returned: AtomicBool,
    reset_holds_lock: AtomicBool,
    reset_waited: AtomicBool,
    login_waited_for_reset: AtomicBool,
}

#[test]
fn given_a_failing_password_reset_holding_the_store_when_another_user_signs_in_then_the_login_waits_for_the_rollback_and_keeps_its_session()
 {
    // GIVEN an API server over a synchronized file-backed store where revoking one user's sessions is forced to fail
    const RESET_METHOD: &str = "update_user_password_and_revoke_sessions";
    let dir = tempfile::TempDir::new().unwrap();
    let path = dir.path().join("rollback.db").to_string_lossy().into_owned();
    let seen = Arc::new(RollbackObservations::default());
    let observer_seen = Arc::clone(&seen);
    let synchronized = Synchronized::with_lock_observer(
        SqliteStore::open(&path, &crate::support::initial_admin_password).unwrap(),
        Box::new(move |method, event| {
            if !observer_seen.observing.load(Ordering::SeqCst) {
                return; // setup calls before the barrier do not count
            }
            let is_reset = method == RESET_METHOD;
            if is_reset && event == LockEvent::Acquired {
                observer_seen.reset_holds_lock.store(true, Ordering::SeqCst);
            } else if is_reset && event == LockEvent::Waiting {
                observer_seen.reset_waited.store(true, Ordering::SeqCst); // something else held the lock first
            } else if !is_reset
                && event == LockEvent::Waiting
                && observer_seen.reset_holds_lock.load(Ordering::SeqCst)
                && !observer_seen.reset_returned.load(Ordering::SeqCst)
            {
                // The reset and the HTTP login are the only callers while the
                // test observes, so this is the login waiting for the reset.
                observer_seen.login_waited_for_reset.store(true, Ordering::SeqCst);
            }
        }),
    );
    let fx = ApiFixture::with_store(Arc::new(synchronized), |_| {});
    let store = fx.store.as_ref();
    let victim_hash = hash_for("victim-password");
    let victim = store
        .create_user(GLOBAL_TENANT_ID, "victim@x.test", &victim_hash, Level::Viewer)
        .unwrap()
        .unwrap();
    store
        .create_user(
            GLOBAL_TENANT_ID,
            "other@x.test",
            &hash_for("other-password"),
            Level::Viewer,
        )
        .unwrap()
        .unwrap();
    store
        .create_session(&make_session("victim-session", victim, now_ms() + HOUR_MS))
        .unwrap();
    // The reset updates the password first, then fails on the revoke and must
    // roll the whole transaction back.
    SideConnection::open(&path).exec(&format!(
        "CREATE TRIGGER force_revoke_failure BEFORE DELETE ON sessions WHEN OLD.user_id = {victim} \
         BEGIN SELECT RAISE(ABORT, 'forced'); END;"
    ));
    let new_hash = hash_for("new-victim-password");

    // WHEN another user signs in while the failing reset holds the store
    let reset_error: Mutex<Option<String>> = Mutex::new(None);
    let login_returned = AtomicBool::new(false);
    let login_status = AtomicI32::new(0);
    let login_cookie = Mutex::new(String::new());
    let writer = SideConnection::open(&path);
    // Holds SQLite's write lock. The reset's BEGIN IMMEDIATE waits for it
    // (busy timeout 5 s) inside the store call, holding the store's lock,
    // until the test releases it.
    writer.exec("BEGIN IMMEDIATE;");
    seen.observing.store(true, Ordering::SeqCst);
    let (reset_held, login_waited, login_still_waiting, both_returned) = thread::scope(|scope| {
        scope.spawn(|| {
            if let Err(error) = store.update_user_password_and_revoke_sessions(victim, &new_hash, "") {
                *reset_error.lock().unwrap_or_else(PoisonError::into_inner) = Some(error.to_string());
            }
            seen.reset_returned.store(true, Ordering::SeqCst);
        });
        let reset_held = poll(|| seen.reset_holds_lock.load(Ordering::SeqCst), Duration::from_secs(5));
        // Sent only once the reset holds the lock, so the login cannot get there first.
        scope.spawn(|| {
            let body = json!({"login": "other@x.test", "password": "other-password"}).to_string();
            if let Some(reply) = fx.client.post_json("/api/login", &[], &body) {
                login_status.store(i32::from(reply.status), Ordering::SeqCst);
                *login_cookie.lock().unwrap_or_else(PoisonError::into_inner) = reply.session_cookie();
            }
            login_returned.store(true, Ordering::SeqCst);
        });
        // The barrier: the login's first store call found the lock held by the
        // reset, which is still inside its call.
        let login_waited = poll(
            || seen.login_waited_for_reset.load(Ordering::SeqCst),
            Duration::from_secs(5),
        );
        let login_still_waiting = !login_returned.load(Ordering::SeqCst);
        writer.exec("ROLLBACK;");
        let both_returned = poll(
            || seen.reset_returned.load(Ordering::SeqCst) && login_returned.load(Ordering::SeqCst),
            Duration::from_secs(10),
        );
        (reset_held, login_waited, login_still_waiting, both_returned)
    });
    seen.observing.store(false, Ordering::SeqCst);

    // THEN the login waits for the reset to roll back, then gets a session that survives it
    // Each barrier fails the test on timeout instead of letting it pass without the overlap it proves.
    assert!(reset_held);
    assert!(!seen.reset_waited.load(Ordering::SeqCst));
    assert!(login_waited);
    assert!(login_still_waiting);
    assert!(both_returned);
    // The reset failed because of the planted trigger, not for some other
    // reason such as a busy timeout on the writer's lock.
    let error = reset_error.lock().unwrap_or_else(PoisonError::into_inner).clone();
    assert!(error.is_some_and(|text| text.contains("forced")));
    assert_eq!(login_status.load(Ordering::SeqCst), 200);
    let cookie = login_cookie.lock().unwrap_or_else(PoisonError::into_inner).clone();
    assert!(!cookie.is_empty());
    assert_eq!(fx.session_status(&cookie), 200);
    assert_eq!(
        store.get_user_by_login("victim@x.test").unwrap().unwrap().password_hash,
        victim_hash
    );
    assert!(store.get_session("victim-session", now_ms()).unwrap().is_some());
}

// ── Purge spacing ────────────────────────────────────────────────────────────

/// An API server that is never started, over a file-backed store whose purge
/// clock the test controls.
struct PurgeWorld {
    api: ApiServer,
    store: Arc<dyn Store>,
    purge_clock_ms: Arc<AtomicI64>,
    purge_reached_store: Arc<AtomicBool>,
    admin_id: i64,
    observer: SideConnection,
    path: String,
    // Dropped last: the ZAP handler's thread must end before its context terminates.
    _zap: Arc<ZapHandler>,
    _ctx: zmq::Context,
    _dir: tempfile::TempDir,
}

impl PurgeWorld {
    fn new() -> Self {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("purge.db").to_string_lossy().into_owned();
        // Set by the lock observer when a purge's store call starts, which is
        // after the purge read its clock on entry.
        let purge_reached_store = Arc::new(AtomicBool::new(false));
        let observer_flag = Arc::clone(&purge_reached_store);
        let store: Arc<dyn Store> = Arc::new(Synchronized::with_lock_observer(
            SqliteStore::open(&path, &crate::support::initial_admin_password).unwrap(),
            Box::new(move |method, event| {
                if event == LockEvent::Acquired && method == "delete_expired_sessions" {
                    observer_flag.store(true, Ordering::SeqCst);
                }
            }),
        ));
        let ctx = zmq::Context::new();
        let zap = Arc::new(ZapHandler::new(&ctx).unwrap());
        // Never started: the test calls the purge directly.
        let api = ApiServer::new(
            Arc::clone(&store),
            Arc::clone(&zap),
            "127.0.0.1",
            0,
            DEFAULT_LOGIN_LOCKOUT_MS,
            DEFAULT_LOGIN_IP_WINDOW_MS,
        )
        .unwrap();
        let purge_clock_ms = Arc::new(AtomicI64::new(0));
        let clock = Arc::clone(&purge_clock_ms);
        api.set_session_purge_clock(Some(Arc::new(move || clock.load(Ordering::SeqCst))));
        let admin_id = store.get_user_by_login("thewatcher").unwrap().unwrap().user_id;
        // Reads the row count on a connection of its own, so whether a purge
        // ran is seen without asking the store under test.
        let observer = SideConnection::open(&path);
        Self {
            api,
            store,
            purge_clock_ms,
            purge_reached_store,
            admin_id,
            observer,
            path,
            _zap: zap,
            _ctx: ctx,
            _dir: dir,
        }
    }

    fn plant_expired_session(&self, token: &str) {
        self.store
            .create_session(&make_session(token, self.admin_id, 1))
            .unwrap();
    }

    fn session_rows(&self) -> i64 {
        self.observer.scalar("SELECT COUNT(*) FROM sessions;")
    }
}

#[test]
fn given_a_purge_held_up_by_another_writer_for_eight_seconds_when_the_next_purges_are_due_then_the_spacing_runs_from_the_end_of_the_slow_purge()
 {
    // GIVEN an API server over a file-backed store whose purge clock the test controls
    let world = PurgeWorld::new();
    // WHEN a purge is held up by another writer and finishes eight seconds after it started
    world.plant_expired_session("expired-1");
    let purge_returned = AtomicBool::new(false);
    let writer = SideConnection::open(&world.path);
    writer.exec("BEGIN IMMEDIATE;");
    let purge_held = thread::scope(|scope| {
        scope.spawn(|| {
            world.api.purge_expired_sessions_if_due(now_ms());
            purge_returned.store(true, Ordering::SeqCst);
        });
        // Advance the clock only once the purge is inside its store call: by
        // then a purge that stamps its entry time has already read the clock
        // (0), so it would wrongly run again at 300'000.
        let purge_reached = poll(
            || world.purge_reached_store.load(Ordering::SeqCst),
            Duration::from_secs(5),
        );
        let purge_held = purge_reached && !purge_returned.load(Ordering::SeqCst);
        world.purge_clock_ms.store(8_000, Ordering::SeqCst);
        writer.exec("ROLLBACK;");
        purge_held
    });
    let after_slow_purge = world.session_rows();

    world.plant_expired_session("expired-2");
    world.purge_clock_ms.store(300_000, Ordering::SeqCst); // five minutes after the start, not after the end
    world.api.purge_expired_sessions_if_due(now_ms());
    let five_minutes_after_start = world.session_rows();
    world.purge_clock_ms.store(308_000, Ordering::SeqCst); // five minutes after the end
    world.api.purge_expired_sessions_if_due(now_ms());
    let five_minutes_after_end = world.session_rows();

    // THEN the next purge runs only once five minutes have passed since the slow one finished
    assert!(purge_held);
    assert_eq!(after_slow_purge, 0);
    assert_eq!(five_minutes_after_start, 1);
    assert_eq!(five_minutes_after_end, 0);
}

#[test]
fn given_the_wall_clock_jumping_a_day_ahead_and_an_hour_behind_when_purges_are_requested_then_the_spacing_follows_the_purge_clock()
 {
    // GIVEN an API server over a file-backed store whose purge clock the test controls
    let world = PurgeWorld::new();
    // WHEN the wall clock jumps a day ahead and then an hour behind between purges
    world.plant_expired_session("expired-1");
    world.api.purge_expired_sessions_if_due(now_ms());
    let after_first = world.session_rows();

    world.plant_expired_session("expired-2");
    world.purge_clock_ms.store(1_000, Ordering::SeqCst);
    world.api.purge_expired_sessions_if_due(now_ms() + 24 * HOUR_MS);
    let after_forward_jump = world.session_rows();
    world.purge_clock_ms.store(301_000, Ordering::SeqCst);
    world.api.purge_expired_sessions_if_due(now_ms() - HOUR_MS);
    let after_backward_jump = world.session_rows();

    // THEN the spacing follows the purge clock, not the wall clock
    assert_eq!(after_first, 0);
    assert_eq!(after_forward_jump, 1); // one second on the purge clock: too soon
    assert_eq!(after_backward_jump, 0); // five minutes on the purge clock: due
}

// current_session purges before it looks the session up, and a purge can be
// held up (here by another writer). The lookup must read the clock again: the
// time read before the purge would still accept a session that expired while
// the purge waited.
#[test]
fn given_a_request_whose_purge_waits_for_another_writer_when_the_session_expires_meanwhile_then_the_lookup_refuses_it()
{
    // GIVEN an API server over a synchronized file-backed store and a session that expires in two seconds
    let dir = tempfile::TempDir::new().unwrap();
    let path = dir.path().join("expiry.db").to_string_lossy().into_owned();
    // When the purge took the store's lock (0 until then). Its cutoff was read before that.
    let purge_reached_at = Arc::new(AtomicI64::new(0));
    let observer_time = Arc::clone(&purge_reached_at);
    let synchronized = Synchronized::with_lock_observer(
        SqliteStore::open(&path, &crate::support::initial_admin_password).unwrap(),
        Box::new(move |method, event| {
            if event == LockEvent::Acquired && method == "delete_expired_sessions" {
                observer_time.store(now_ms(), Ordering::SeqCst);
            }
        }),
    );
    let fx = ApiFixture::with_store(Arc::new(synchronized), |_| {});
    let admin_id = fx.store.get_user_by_login("thewatcher").unwrap().unwrap().user_id;
    // Long enough for the request to read its purge cutoff before the session
    // expires on a loaded runner (600 ms was not enough on windows-latest), and
    // short enough that the held purge stays well inside SQLite's 5 s busy timeout.
    let expires_at = now_ms() + 2_000;
    fx.store
        .create_session(&make_session("short-lived", admin_id, expires_at))
        .unwrap();
    let observer = SideConnection::open(&path);

    // WHEN the first request's purge waits for another writer until after the session expired
    let status = AtomicI32::new(0);
    let writer = SideConnection::open(&path);
    writer.exec("BEGIN IMMEDIATE;");
    let (purge_reached, expired_while_held, request_waiting) = thread::scope(|scope| {
        scope.spawn(|| {
            let reply = fx.client.get("/api/session", &[("Cookie", "tw_session=short-lived")]);
            status.store(reply.map_or(-1, |reply| i32::from(reply.status)), Ordering::SeqCst);
        });
        let purge_reached = poll(|| purge_reached_at.load(Ordering::SeqCst) != 0, Duration::from_secs(5));
        let expired_while_held = poll(|| now_ms() > expires_at + 50, Duration::from_secs(5));
        let request_waiting = status.load(Ordering::SeqCst) == 0;
        writer.exec("ROLLBACK;");
        (purge_reached, expired_while_held, request_waiting)
    });
    let sessions_left = observer.scalar(&format!("SELECT COUNT(*) FROM sessions WHERE user_id={admin_id};"));

    // THEN the purge's earlier cutoff kept the row, but the lookup refuses the expired session
    assert!(purge_reached);
    assert!(
        purge_reached_at.load(Ordering::SeqCst) < expires_at,
        "the purge read its cutoff after the session expired, so the scenario did not happen"
    );
    assert!(expired_while_held);
    assert!(request_waiting);
    assert_eq!(sessions_left, 1);
    assert_eq!(status.load(Ordering::SeqCst), 401);
}

// ── Self-service change waiting for the write lock ───────────────────────────

// SQLite runs the change under BEGIN IMMEDIATE, which waits (busy timeout) for
// any other writer on the file. Expiry has to be judged once the change holds
// the write lock, not when it was asked for.
#[test]
fn given_a_self_service_change_waiting_for_another_writer_when_the_session_expires_meanwhile_then_the_clock_is_read_only_after_the_lock_is_taken_and_the_session_is_refused()
 {
    // GIVEN a file-backed store and a user whose session expires at 10'000 on the change's clock
    let dir = tempfile::TempDir::new().unwrap();
    let path = dir.path().join("cas.db").to_string_lossy().into_owned();
    let store = Synchronized::new(SqliteStore::open(&path, &crate::support::initial_admin_password).unwrap());
    let user_id = store
        .create_user(GLOBAL_TENANT_ID, "ivy@x.test", "old-hash", Level::Viewer)
        .unwrap()
        .unwrap();
    const EXPIRES_AT: i64 = 10_000;
    store
        .create_session(&make_session("ivy-1", user_id, EXPIRES_AT))
        .unwrap();
    store
        .create_session(&make_session("ivy-2", user_id, 4_000_000_000_000))
        .unwrap();

    // WHEN the session expires while the change waits for another writer
    let clock_ms = AtomicI64::new(5_000);
    let writer_holds = AtomicBool::new(true);
    let reads_while_held = AtomicUsize::new(0);
    let status = Mutex::new(None);
    let writer = SideConnection::open(&path);
    writer.exec("BEGIN IMMEDIATE;");
    let read_before_lock = thread::scope(|scope| {
        scope.spawn(|| {
            let clock = || {
                if writer_holds.load(Ordering::SeqCst) {
                    reads_while_held.fetch_add(1, Ordering::SeqCst);
                }
                clock_ms.load(Ordering::SeqCst)
            };
            let result = store
                .update_user_password_if_current_and_revoke_sessions(user_id, "old-hash", "new-hash", "ivy-1", &clock)
                .unwrap();
            *status.lock().unwrap_or_else(PoisonError::into_inner) = Some(result.status);
        });
        // A change that reads the clock on entry does so within milliseconds;
        // one that reads it once it holds the write lock cannot until the
        // writer lets go.
        let read_before_lock = poll(
            || reads_while_held.load(Ordering::SeqCst) > 0,
            Duration::from_millis(300),
        );
        clock_ms.store(EXPIRES_AT, Ordering::SeqCst);
        writer_holds.store(false, Ordering::SeqCst);
        writer.exec("ROLLBACK;");
        read_before_lock
    });

    // THEN it reads the clock only after taking the lock, and refuses the expired session
    assert!(!read_before_lock);
    assert_eq!(
        *status.lock().unwrap_or_else(PoisonError::into_inner),
        Some(PasswordChangeStatus::SessionEnded)
    );
    assert_eq!(
        store.get_user_by_login("ivy@x.test").unwrap().unwrap().password_hash,
        "old-hash"
    );
    assert!(store.get_session("ivy-2", 5_000).unwrap().is_some());
}

// ── A missing user versus a user with no sessions ────────────────────────────

#[test]
fn given_a_user_with_no_sessions_when_the_password_is_replaced_then_the_change_is_reported_with_zero_sessions_revoked()
{
    // GIVEN a store with a user who has no sessions
    let store = make_store("sqlite", ":memory:", &crate::support::initial_admin_password).unwrap();
    let user_id = store
        .create_user(GLOBAL_TENANT_ID, "kate@x.test", &hash_for("pw"), Level::Viewer)
        .unwrap()
        .unwrap();
    // WHEN the password of an existing user is replaced
    let result = store
        .update_user_password_and_revoke_sessions(user_id, &hash_for("new-pw"), "")
        .unwrap();
    // THEN the change is reported with zero sessions revoked
    assert_eq!(result, Some(0));
}

#[test]
fn given_a_store_when_the_password_of_a_missing_user_is_replaced_then_the_store_reports_that_no_user_was_updated() {
    // GIVEN a store with a user who has no sessions
    let store = make_store("sqlite", ":memory:", &crate::support::initial_admin_password).unwrap();
    store
        .create_user(GLOBAL_TENANT_ID, "kate@x.test", &hash_for("pw"), Level::Viewer)
        .unwrap()
        .unwrap();
    // WHEN the password of a user that does not exist is replaced
    let result = store
        .update_user_password_and_revoke_sessions(987_654, &hash_for("new-pw"), "")
        .unwrap();
    // THEN the store reports that no user was updated
    assert_eq!(result, None);
}

// ── NUL bytes in logins ──────────────────────────────────────────────────

#[test]
fn given_logins_naming_the_admin_with_a_nul_byte_when_sent_with_the_right_password_then_every_one_is_a_bad_request_and_the_real_login_still_works()
 {
    // GIVEN an API server whose admin account is thewatcher
    let fx = ApiFixture::new();
    let admin = fx.login_default_admin();
    assert!(!admin.is_empty());

    // WHEN logins name the admin with a NUL byte and a different suffix each time, with the right password
    let mut replies = Vec::new();
    for i in 0..12 {
        let body = json!({"login": format!("thewatcher\0{i}"), "password": ADMIN_PASSWORD}).to_string();
        let reply = fx
            .client
            .post_json("/api/login", &[], &body)
            .expect("the server answers");
        replies.push((reply.status, reply.has_header("Set-Cookie")));
    }

    // THEN every one is refused as a bad request, never reaching the account or the throttle
    for (status, has_cookie) in replies {
        assert_eq!(status, 400);
        assert!(!has_cookie);
    }
    assert!(!fx.login_default_admin().is_empty());
}

#[test]
fn given_an_admin_when_a_user_is_created_with_a_nul_byte_in_the_name_then_it_is_rejected_and_no_account_exists() {
    // GIVEN an API server whose admin account is thewatcher
    let fx = ApiFixture::new();
    let admin = fx.login_default_admin();
    assert!(!admin.is_empty());

    // WHEN a user is created with a NUL byte in the name
    let body = json!({ "login": "evil\0x@x.test", "password": "pw-123456", "group": "viewer" }).to_string();
    let reply = fx
        .client
        .post_json("/api/users", &[("Cookie", admin.as_str())], &body)
        .expect("the server answers");

    // THEN it is rejected and no account exists
    assert_eq!(reply.status, 400);
    assert_eq!(fx.store.list_users(GLOBAL_TENANT_ID).unwrap().len(), 1);
}
