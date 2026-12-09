//! Session tokens at rest (#145): the sessions table holds SHA-256 hashes, and
//! the one-time upgrade clears sessions stored as raw tokens (port of the
//! "Session tokens at rest (#145)" section of `server_tests/store_test.cpp`).
//! SQLite only, except the revoke and purge scenarios at the end (port of
//! `server_tests/auth_sessions_test.cpp`), which run on every backend; the
//! other scenarios read the database file directly, and their PostgreSQL
//! equivalents live in the PostgreSQL store tests.

mod support;

use rusqlite::Connection;
use support::store_backend::{db_path, sqlite_store, store_scenarios};
use thewatcher_server::session_token::hash_session_token;
use thewatcher_server::store::{SessionRecord, Store};

/// Reads the sessions table through a second connection, so the test sees what
/// is really on disk rather than what the store hands back.
fn stored_session_tokens(path: &str) -> Vec<String> {
    let conn = Connection::open(path).unwrap();
    let mut stmt = conn.prepare("SELECT token FROM sessions ORDER BY token;").unwrap();
    stmt.query_map([], |row| row.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

fn run_raw_sql(path: &str, sql: &str) {
    Connection::open(path).unwrap().execute_batch(sql).unwrap();
}

fn make_admin_session(token: &str, expires_at: i64) -> SessionRecord {
    SessionRecord {
        token: token.to_string(),
        user_id: 1, // the bootstrapped admin
        created_at: 1000,
        expires_at,
        ..SessionRecord::default()
    }
}

fn hashed(token: &str) -> String {
    hash_session_token(token).unwrap()
}

/// A file-backed store holding a session created with a raw token.
fn store_with_one_session(name: &str) -> (tempfile::TempDir, String, Box<dyn Store>) {
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(dir.path(), name);
    let store = sqlite_store(&path);
    store
        .create_session(&make_admin_session("raw-token-one", 99999))
        .unwrap();
    (dir, path, store)
}

#[test]
fn given_the_well_known_test_vectors_when_hashing_then_the_helper_reproduces_them() {
    // GIVEN the well-known SHA-256 test vectors
    // WHEN tokens are hashed
    // THEN the helper reproduces them
    assert_eq!(
        hashed("abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        hashed(""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
}

#[test]
fn given_a_session_with_a_raw_token_when_the_table_is_read_then_it_holds_the_hash_and_no_row_equals_the_raw_token() {
    // GIVEN a file-backed store holding a session created with a raw token
    let (_dir, path, _store) = store_with_one_session("session-hash.db");
    // WHEN the table is read
    let rows = stored_session_tokens(&path);
    // THEN the table holds the hex hash and no row equals the raw token
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0], hashed("raw-token-one"));
    assert_ne!(rows[0], "raw-token-one");
}

#[test]
fn given_a_stored_session_when_looked_up_with_the_raw_token_then_the_record_carries_the_raw_token() {
    // GIVEN a stored session
    let (_dir, _path, store) = store_with_one_session("session-lookup.db");
    // WHEN the session is looked up with the raw token
    let found = store.get_session("raw-token-one", 5000).unwrap();
    // THEN the record carries the raw token, so passing it back never hashes twice
    let found = found.unwrap();
    assert_eq!(found.token, "raw-token-one");
    assert!(store.get_session(&found.token, 5000).unwrap().is_some());
}

#[test]
fn given_a_stored_session_when_the_stored_hash_is_presented_as_a_token_then_it_does_not_authenticate() {
    // GIVEN a stored session
    let (_dir, _path, store) = store_with_one_session("session-hash-replay.db");
    // WHEN the stored hash is presented as if it were a token
    let found = store.get_session(&hashed("raw-token-one"), 5000).unwrap();
    // THEN it does not authenticate
    assert!(found.is_none());
}

#[test]
fn given_a_stored_session_when_deleted_by_its_raw_token_then_it_is_gone() {
    // GIVEN a stored session
    let (_dir, path, store) = store_with_one_session("session-delete.db");
    // WHEN the session is deleted by its raw token
    store.delete_session("raw-token-one").unwrap();
    // THEN it is gone
    assert!(store.get_session("raw-token-one", 5000).unwrap().is_none());
    assert!(stored_session_tokens(&path).is_empty());
}

#[test]
fn given_two_sessions_when_the_users_sessions_are_revoked_except_the_first_then_only_the_kept_session_survives() {
    // GIVEN a stored session
    let (_dir, _path, store) = store_with_one_session("session-keep.db");
    // WHEN a second session is created and the user's sessions are revoked except the first
    store
        .create_session(&make_admin_session("raw-token-two", 99999))
        .unwrap();
    let revoked = store.delete_sessions_for_user(1, "raw-token-one").unwrap();
    // THEN only the kept session survives
    assert_eq!(revoked, 1);
    assert!(store.get_session("raw-token-one", 5000).unwrap().is_some());
    assert!(store.get_session("raw-token-two", 5000).unwrap().is_none());
}

#[test]
fn given_two_sessions_when_revoked_with_no_kept_token_then_every_session_goes() {
    // GIVEN a stored session
    let (_dir, path, store) = store_with_one_session("session-revoke-all.db");
    store
        .create_session(&make_admin_session("raw-token-two", 99999))
        .unwrap();
    // WHEN the user's sessions are revoked with no kept token
    let revoked = store.delete_sessions_for_user(1, "").unwrap();
    // THEN every session goes
    assert_eq!(revoked, 2);
    assert!(stored_session_tokens(&path).is_empty());
}

#[test]
fn given_two_sessions_when_a_password_change_keeps_the_callers_raw_token_then_that_session_survives_and_the_other_is_revoked()
 {
    // GIVEN a stored session
    let (_dir, _path, store) = store_with_one_session("session-password.db");
    store
        .create_session(&make_admin_session("raw-token-two", 99999))
        .unwrap();
    // WHEN a password change keeps the caller's raw token
    let revoked = store
        .update_user_password_and_revoke_sessions(1, "new-hash", "raw-token-two")
        .unwrap();
    // THEN that session survives and the other is revoked
    assert_eq!(revoked, Some(1));
    assert!(store.get_session("raw-token-two", 5000).unwrap().is_some());
    assert!(store.get_session("raw-token-one", 5000).unwrap().is_none());
}

#[test]
fn given_an_expired_session_when_expired_sessions_are_purged_then_only_the_expired_row_is_removed() {
    // GIVEN a stored session and an expired one
    let (_dir, path, store) = store_with_one_session("session-purge.db");
    store
        .create_session(&make_admin_session("raw-token-old", 2000))
        .unwrap();
    // WHEN an expired session is purged
    let purged = store.delete_expired_sessions(5000).unwrap();
    // THEN only the expired row is removed
    assert_eq!(purged, 1);
    assert_eq!(stored_session_tokens(&path), vec![hashed("raw-token-one")]);
}

#[test]
fn given_current_credentials_when_a_session_is_created_after_the_check_then_the_table_holds_only_the_hash() {
    // GIVEN a file-backed store and the admin's current password hash
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(dir.path(), "session-hash-login.db");
    let store = sqlite_store(&path);
    let admin = store.get_user_by_username("thewatcher").unwrap().unwrap();
    // WHEN create_session_if_credentials_current succeeds
    assert!(
        store
            .create_session_if_credentials_current(&make_admin_session("login-token", 99999), &admin.password_hash)
            .unwrap()
    );
    // THEN the table holds only the hash and the raw token still looks up
    assert_eq!(stored_session_tokens(&path), vec![hashed("login-token")]);
    let found = store.get_session("login-token", 5000).unwrap().unwrap();
    assert_eq!(found.token, "login-token");
}

/// A database from before token hashing holding a raw-token session: the
/// schema, no migration marker, and a raw token in the sessions table.
fn legacy_database(name: &str) -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(dir.path(), name);
    drop(sqlite_store(&path));
    // Dropping every setting removes the marker whatever it is called.
    run_raw_sql(
        &path,
        "DELETE FROM server_settings;\
         INSERT INTO sessions(token,user_id,created_at,expires_at) \
         VALUES('legacy-raw-token',1,1000,99999999999);",
    );
    assert_eq!(stored_session_tokens(&path), vec!["legacy-raw-token".to_string()]);
    (dir, path)
}

#[test]
fn given_a_pre_hashing_database_when_the_upgraded_server_opens_it_then_the_old_session_is_gone() {
    // GIVEN a database from before token hashing holding a raw-token session
    let (_dir, path) = legacy_database("session-migrate.db");
    // WHEN the upgraded server opens it
    let upgraded = sqlite_store(&path);
    // THEN the old session is gone and its raw token no longer authenticates
    assert!(stored_session_tokens(&path).is_empty());
    assert!(upgraded.get_session("legacy-raw-token", 5000).unwrap().is_none());
}

#[test]
fn given_an_upgraded_database_when_a_session_is_created_and_the_server_restarts_then_the_migration_does_not_run_again()
{
    // GIVEN an upgraded database
    let (_dir, path) = legacy_database("session-migrate-restart.db");
    let upgraded = sqlite_store(&path);
    // WHEN a new session is created and the server is restarted
    upgraded
        .create_session(&make_admin_session("fresh-token", 99999999999))
        .unwrap();
    let restarted = sqlite_store(&path);
    // THEN the new session survives
    assert!(restarted.get_session("fresh-token", 5000).unwrap().is_some());
    assert_eq!(stored_session_tokens(&path), vec![hashed("fresh-token")]);
}

#[test]
fn given_a_brand_new_database_when_a_session_is_made_and_it_is_opened_again_then_the_session_is_still_there() {
    // GIVEN a brand new database
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(dir.path(), "session-migrate-new.db");
    // WHEN it is opened, a session is made and it is opened again
    {
        let first = sqlite_store(&path);
        first
            .create_session(&make_admin_session("kept-token", 99999999999))
            .unwrap();
    }
    let second = sqlite_store(&path);
    // THEN the session is still there
    assert!(second.get_session("kept-token", 5000).unwrap().is_some());
}

// ── Revoking and purging with two users ──────────────────────────────────────

const NOW: i64 = 1_000_000;
const HOUR_MS: i64 = 3_600_000;

fn session_of(token: &str, user_id: i64, expires_at: i64) -> SessionRecord {
    SessionRecord {
        token: token.to_string(),
        user_id,
        created_at: 1000,
        expires_at,
        ..SessionRecord::default()
    }
}

/// Two users and five sessions: alice-1, alice-2 and bob-1 live, alice-old and
/// bob-old expired. Returns (alice, bob).
fn two_users_with_sessions(store: &dyn Store) -> (i64, i64) {
    let alice = store.create_user("alice", "hash", "global_viewer").unwrap();
    let bob = store.create_user("bob", "hash", "global_viewer").unwrap();
    for session in [
        session_of("alice-1", alice, NOW + HOUR_MS),
        session_of("alice-2", alice, NOW + HOUR_MS),
        session_of("bob-1", bob, NOW + HOUR_MS),
        session_of("alice-old", alice, NOW - 1),
        session_of("bob-old", bob, NOW - HOUR_MS),
    ] {
        store.create_session(&session).unwrap();
    }
    (alice, bob)
}

store_scenarios! {
    given_two_users_with_sessions_when_all_of_one_users_sessions_are_revoked_then_only_that_users_sessions_are_gone(store) {
        // GIVEN a store with two users and several sessions
        let (alice, _bob) = two_users_with_sessions(store);
        // WHEN all of one user's sessions are revoked
        let removed = store.delete_sessions_for_user(alice, "").unwrap();
        // THEN only that user's sessions are gone, expired rows included
        assert_eq!(removed, 3);
        assert!(store.get_session("alice-1", NOW).unwrap().is_none());
        assert!(store.get_session("alice-2", NOW).unwrap().is_none());
        assert!(store.get_session("bob-1", NOW).unwrap().is_some());
    }

    given_two_users_with_sessions_when_a_users_sessions_are_revoked_except_one_token_then_the_kept_session_stays_valid_and_the_others_are_removed(store) {
        // GIVEN a store with two users and several sessions
        let (alice, _bob) = two_users_with_sessions(store);
        // WHEN a user's sessions are revoked except one token
        let removed = store.delete_sessions_for_user(alice, "alice-1").unwrap();
        // THEN the kept session stays valid and the others are removed
        assert_eq!(removed, 2);
        assert!(store.get_session("alice-1", NOW).unwrap().is_some());
        assert!(store.get_session("alice-2", NOW).unwrap().is_none());
    }

    given_two_users_with_sessions_when_expired_sessions_are_purged_then_only_the_expired_rows_are_removed_and_live_sessions_survive(store) {
        // GIVEN a store with two users and several sessions
        let (_alice, _bob) = two_users_with_sessions(store);
        // WHEN expired sessions are purged
        let removed = store.delete_expired_sessions(NOW).unwrap();
        // THEN exactly the two expired rows are removed and the live sessions survive
        assert_eq!(removed, 2);
        assert!(store.get_session("alice-1", NOW).unwrap().is_some());
        assert!(store.get_session("bob-1", NOW).unwrap().is_some());
        // AND a second purge removes nothing
        assert_eq!(store.delete_expired_sessions(NOW).unwrap(), 0);
    }

    given_a_user_with_sessions_when_the_password_is_replaced_at_sign_in_with_the_verified_hash_then_every_old_session_is_revoked_and_the_new_one_is_live(store) {
        // GIVEN a store with two users and several sessions
        let (alice, _bob) = two_users_with_sessions(store);
        // WHEN alice's password is replaced at sign-in, with the hash the sign-in verified
        let revoked = store
            .update_user_password_if_current_and_create_session(&session_of("alice-new", alice, NOW + HOUR_MS), "hash", "new-hash")
            .unwrap();
        // THEN every old session of alice is revoked (expired ones included), the new one is live
        assert_eq!(revoked, Some(3));
        assert!(store.get_session("alice-1", NOW).unwrap().is_none());
        assert!(store.get_session("alice-2", NOW).unwrap().is_none());
        assert!(store.get_session("alice-new", NOW).unwrap().is_some());
        // AND the new hash is stored, and bob is untouched
        assert_eq!(store.get_user_by_username("alice").unwrap().unwrap().password_hash, "new-hash");
        assert!(store.get_session("bob-1", NOW).unwrap().is_some());
    }

    given_a_password_changed_after_the_sign_in_verified_it_when_it_is_replaced_at_sign_in_then_nothing_changes(store) {
        // GIVEN a store with two users and several sessions
        let (alice, _bob) = two_users_with_sessions(store);
        // WHEN the sign-in verified a hash that is no longer alice's
        let revoked = store
            .update_user_password_if_current_and_create_session(&session_of("alice-new", alice, NOW + HOUR_MS), "stale-hash", "new-hash")
            .unwrap();
        // THEN nothing changes: no session is created or revoked and the hash stays
        assert_eq!(revoked, None);
        assert!(store.get_session("alice-new", NOW).unwrap().is_none());
        assert!(store.get_session("alice-1", NOW).unwrap().is_some());
        assert_eq!(store.get_user_by_username("alice").unwrap().unwrap().password_hash, "hash");
    }

    given_a_disabled_user_when_the_password_is_replaced_at_sign_in_then_nothing_changes(store) {
        // GIVEN a disabled user
        let (alice, _bob) = two_users_with_sessions(store);
        assert_eq!(store.disable_user(alice, &thewatcher_server::store::UserScope::default()).unwrap(), 1);
        // WHEN the password is replaced at sign-in
        let revoked = store
            .update_user_password_if_current_and_create_session(&session_of("alice-new", alice, NOW + HOUR_MS), "hash", "new-hash")
            .unwrap();
        // THEN nothing changes
        assert_eq!(revoked, None);
        assert!(store.get_session("alice-new", NOW).unwrap().is_none());
        assert_eq!(store.get_user_by_username("alice").unwrap().unwrap().password_hash, "hash");
    }

    given_an_unknown_user_when_the_password_is_replaced_at_sign_in_then_nothing_is_created(store) {
        // GIVEN a store without user 999
        // WHEN a sign-in replaces the password of user 999
        let revoked = store
            .update_user_password_if_current_and_create_session(&session_of("ghost", 999, NOW + HOUR_MS), "hash", "new-hash")
            .unwrap();
        // THEN nothing is created
        assert_eq!(revoked, None);
        assert!(store.get_session("ghost", NOW).unwrap().is_none());
    }
}
