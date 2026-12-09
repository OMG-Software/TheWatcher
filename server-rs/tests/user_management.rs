//! User management (issue #64; port of `server_tests/user_management_test.cpp`).
//!
//! - Role and group membership can be edited (PUT /api/users/:id).
//! - Group admins manage the users of their own groups and nothing beyond.
//! - The last enabled global admin cannot be disabled, deleted or demoted, and
//!   the check lives in the store so concurrent requests cannot both pass it.
//! - Role and group changes apply to live sessions immediately: a session
//!   stores only the user id and the role is read on every request.

mod support;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};

use serde_json::{Value, json};
use support::api::{ApiFixture, HttpClient, login_as, login_as_default_admin};
use thewatcher_server::store::{
    LAST_GLOBAL_ADMIN, OUT_OF_SCOPE, SessionRecord, Store, StoreError, UserRecord, UserScope, make_store,
};

// ── Helpers ──────────────────────────────────────────────────────────────────

/// Clears the built-in flag on the bootstrap admin, so it behaves like any
/// other global admin. Databases created before the built-in guard existed look
/// like this, and it is the only way to reach "last global admin" through the
/// store, because the built-in admin otherwise always counts as one.
fn clear_built_in_flag(db_path: &str) {
    // Create the schema and bootstrap admin, then close the store again.
    drop(make_store("sqlite", db_path, &crate::support::initial_admin_password).unwrap());
    let db = rusqlite::Connection::open(db_path).unwrap();
    db.execute("UPDATE users SET built_in=0;", []).unwrap();
}

fn find_user(store: &dyn Store, username: &str) -> Option<UserRecord> {
    store.get_user_by_username(username).unwrap()
}

fn groups_of(store: &dyn Store, user_id: i64) -> Vec<i64> {
    store.get_user_groups(user_id).unwrap()
}

fn memory_store() -> Arc<dyn Store> {
    make_store("sqlite", ":memory:", &crate::support::initial_admin_password).unwrap()
}

fn unrestricted() -> UserScope {
    UserScope::default()
}

/// A client signed in as the default admin.
fn admin_client(fx: &ApiFixture) -> HttpClient {
    let mut client = fx.client.clone();
    assert!(login_as_default_admin(&mut client));
    client
}

/// A client signed in as `username`.
fn sign_in(fx: &ApiFixture, username: &str, password: &str) -> HttpClient {
    let mut client = fx.client.clone();
    assert!(login_as(&mut client, username, password));
    client
}

fn create_group(admin: &HttpClient, name: &str) -> i64 {
    let reply = admin
        .post_json("/api/groups", &[], &json!({ "name": name }).to_string())
        .unwrap();
    assert_eq!(reply.status, 200);
    reply.json()["group_id"].as_i64().unwrap()
}

fn create_user(admin: &HttpClient, name: &str, role: &str, groups: &[i64]) -> i64 {
    let body = json!({
        "username": name,
        "password": format!("password-for-{name}"),
        "role": role,
        "group_ids": groups,
    });
    let reply = admin.post_json("/api/users", &[], &body.to_string()).unwrap();
    assert_eq!(reply.status, 200);
    reply.json()["user_id"].as_i64().unwrap()
}

fn put_user(client: &HttpClient, user_id: i64, body: &Value) -> u16 {
    client
        .put_json(&format!("/api/users/{user_id}"), &[], &body.to_string())
        .unwrap()
        .status
}

fn put_action(client: &HttpClient, user_id: i64, action: &str) -> u16 {
    client
        .put_json(&format!("/api/users/{user_id}/{action}"), &[], "")
        .unwrap()
        .status
}

fn delete_user(client: &HttpClient, user_id: i64) -> u16 {
    client.delete(&format!("/api/users/{user_id}"), &[]).unwrap().status
}

fn session_role(client: &HttpClient) -> Value {
    client.get("/api/session", &[]).unwrap().json()["role"].clone()
}

// ── Store: access edits and the last-admin guard ─────────────────────────────

struct Alice {
    store: Arc<dyn Store>,
    id: i64,
    group_a: i64,
    group_b: i64,
}

fn alice() -> Alice {
    // GIVEN a store with a group viewer in one group
    let store = memory_store();
    let group_a = store.create_group("A").unwrap();
    let group_b = store.create_group("B").unwrap();
    let id = store.create_user("alice", "hash", "group_viewer").unwrap();
    store.set_user_groups(id, &[group_a]).unwrap();
    Alice {
        store,
        id,
        group_a,
        group_b,
    }
}

#[test]
fn given_a_group_viewer_when_role_and_groups_are_updated_together_then_both_change_and_one_row_is_reported() {
    let a = alice();
    // WHEN role and groups are updated together
    let changed = a
        .store
        .update_user_access(a.id, Some("group_operator"), Some(&[a.group_b]), &unrestricted())
        .unwrap();
    // THEN both change and one row is reported
    assert_eq!(changed, 1);
    assert_eq!(find_user(a.store.as_ref(), "alice").unwrap().role, "group_operator");
    assert_eq!(groups_of(a.store.as_ref(), a.id), vec![a.group_b]);
}

#[test]
fn given_a_group_viewer_when_only_the_groups_are_updated_then_the_role_is_untouched() {
    let a = alice();
    // WHEN only the groups are updated
    assert_eq!(
        a.store
            .update_user_access(a.id, None, Some(&[a.group_a, a.group_b]), &unrestricted())
            .unwrap(),
        1
    );
    // THEN the role is untouched
    assert_eq!(find_user(a.store.as_ref(), "alice").unwrap().role, "group_viewer");
    assert_eq!(groups_of(a.store.as_ref(), a.id), vec![a.group_a, a.group_b]);
}

#[test]
fn given_a_group_viewer_when_only_the_role_is_updated_then_the_groups_are_untouched() {
    let a = alice();
    // WHEN only the role is updated
    assert_eq!(
        a.store
            .update_user_access(a.id, Some("group_admin"), None, &unrestricted())
            .unwrap(),
        1
    );
    // THEN the groups are untouched
    assert_eq!(find_user(a.store.as_ref(), "alice").unwrap().role, "group_admin");
    assert_eq!(groups_of(a.store.as_ref(), a.id), vec![a.group_a]);
}

#[test]
fn given_a_group_viewer_when_the_groups_include_a_missing_one_then_the_whole_update_is_rolled_back() {
    let a = alice();
    // WHEN the groups include one that does not exist
    let result = a
        .store
        .update_user_access(a.id, Some("group_operator"), Some(&[999_999]), &unrestricted());
    // THEN the whole update is rolled back
    assert!(result.is_err());
    assert_eq!(find_user(a.store.as_ref(), "alice").unwrap().role, "group_viewer");
    assert_eq!(groups_of(a.store.as_ref(), a.id), vec![a.group_a]);
}

#[test]
fn given_a_store_when_an_unknown_user_is_updated_then_no_rows_change() {
    let a = alice();
    // WHEN an unknown user is updated
    // THEN no rows change
    assert_eq!(
        a.store
            .update_user_access(424_242, Some("group_viewer"), None, &unrestricted())
            .unwrap(),
        0
    );
}

#[test]
fn given_the_built_in_admin_when_its_role_is_changed_then_nothing_changes() {
    // GIVEN a store with the bootstrapped built-in admin
    let store = memory_store();
    let admin = find_user(store.as_ref(), "thewatcher").unwrap();
    assert!(admin.built_in);
    // WHEN its role is changed
    let changed = store
        .update_user_access(admin.user_id, Some("group_viewer"), None, &unrestricted())
        .unwrap();
    // THEN nothing changes
    assert_eq!(changed, 0);
    assert_eq!(find_user(store.as_ref(), "thewatcher").unwrap().role, "global_admin");
}

#[test]
fn given_a_global_operator_with_a_live_session_when_demoted_then_the_same_session_carries_the_new_role() {
    // GIVEN a global operator holding a live session
    let store = memory_store();
    let id = store.create_user("bob", "hash", "global_operator").unwrap();
    store
        .create_session(&SessionRecord {
            token: "bob-token".into(),
            user_id: id,
            created_at: 1000,
            expires_at: 999_999_999_999,
            ..SessionRecord::default()
        })
        .unwrap();
    // WHEN an admin demotes the user
    assert_eq!(
        store
            .update_user_access(id, Some("group_viewer"), None, &unrestricted())
            .unwrap(),
        1
    );
    // THEN the same session now carries the new role, so no revocation is needed
    let after = store.get_session("bob-token", 2000).unwrap().unwrap();
    assert_eq!(after.role, "group_viewer");
}

struct Sole {
    _dir: tempfile::TempDir,
    store: Arc<dyn Store>,
    db_path: String,
    sole: UserRecord,
}

fn sole_admin() -> Sole {
    // GIVEN a database whose only global admin is an ordinary (non built-in) account
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("users.db").to_string_lossy().into_owned();
    clear_built_in_flag(&db_path);
    let store = make_store("sqlite", &db_path, &crate::support::initial_admin_password).unwrap();
    let sole = find_user(store.as_ref(), "thewatcher").unwrap();
    assert!(!sole.built_in);
    Sole {
        _dir: dir,
        store,
        db_path,
        sole,
    }
}

#[test]
fn given_the_only_global_admin_when_it_is_disabled_then_the_change_is_refused_and_it_stays_enabled() {
    let s = sole_admin();
    // WHEN it is disabled
    // THEN the change is refused and the account stays enabled
    assert_eq!(
        s.store.disable_user(s.sole.user_id, &unrestricted()).unwrap(),
        LAST_GLOBAL_ADMIN
    );
    assert!(!find_user(s.store.as_ref(), "thewatcher").unwrap().disabled);
}

#[test]
fn given_the_only_global_admin_when_it_is_deleted_then_the_change_is_refused_and_it_still_exists() {
    let s = sole_admin();
    // WHEN it is deleted
    // THEN the change is refused and the account still exists
    assert_eq!(
        s.store.delete_user(s.sole.user_id, &unrestricted()).unwrap(),
        LAST_GLOBAL_ADMIN
    );
    assert!(find_user(s.store.as_ref(), "thewatcher").is_some());
}

#[test]
fn given_the_only_global_admin_when_it_is_demoted_then_the_change_is_refused_and_the_role_is_kept() {
    let s = sole_admin();
    // WHEN it is demoted to a group role
    // THEN the change is refused and the role is kept
    assert_eq!(
        s.store
            .update_user_access(s.sole.user_id, Some("group_admin"), None, &unrestricted())
            .unwrap(),
        LAST_GLOBAL_ADMIN
    );
    assert_eq!(find_user(s.store.as_ref(), "thewatcher").unwrap().role, "global_admin");
}

#[test]
fn given_the_only_global_admin_when_only_its_groups_are_edited_then_the_edit_is_allowed() {
    let s = sole_admin();
    // WHEN only its groups are edited
    // THEN the edit is allowed because the role is unchanged
    assert_eq!(
        s.store
            .update_user_access(s.sole.user_id, None, Some(&[]), &unrestricted())
            .unwrap(),
        1
    );
}

#[test]
fn given_a_second_global_admin_when_either_is_removed_then_the_first_goes_and_never_both() {
    let s = sole_admin();
    // WHEN a second global admin exists
    let second = s.store.create_user("second", "hash", "global_admin").unwrap();
    // THEN either admin can be removed, but never both
    assert_eq!(s.store.delete_user(s.sole.user_id, &unrestricted()).unwrap(), 1);
    assert_eq!(
        s.store.disable_user(second, &unrestricted()).unwrap(),
        LAST_GLOBAL_ADMIN
    );
    assert_eq!(s.store.delete_user(second, &unrestricted()).unwrap(), LAST_GLOBAL_ADMIN);
}

#[test]
fn given_the_other_global_admin_is_disabled_when_the_sole_admin_is_deleted_then_it_is_refused() {
    let s = sole_admin();
    // WHEN the other global admin is already disabled
    let second = s.store.create_user("second", "hash", "global_admin").unwrap();
    assert_eq!(s.store.disable_user(second, &unrestricted()).unwrap(), 1);
    // THEN a disabled admin does not count, so the enabled one is still the last
    assert_eq!(
        s.store.delete_user(s.sole.user_id, &unrestricted()).unwrap(),
        LAST_GLOBAL_ADMIN
    );
}

#[test]
fn given_another_admin_with_the_legacy_role_name_when_the_sole_admin_is_deleted_then_it_succeeds() {
    let s = sole_admin();
    // WHEN the other admin uses the legacy role name
    s.store.create_user("legacy", "hash", "admin").unwrap();
    // THEN it counts as a global admin
    assert_eq!(s.store.delete_user(s.sole.user_id, &unrestricted()).unwrap(), 1);
}

#[test]
fn given_a_non_admin_account_when_it_is_removed_then_the_guard_does_not_interfere() {
    let s = sole_admin();
    // WHEN a non-admin account is removed
    let viewer = s.store.create_user("viewer", "hash", "global_viewer").unwrap();
    // THEN the guard does not interfere
    assert_eq!(s.store.disable_user(viewer, &unrestricted()).unwrap(), 1);
    assert_eq!(s.store.delete_user(viewer, &unrestricted()).unwrap(), 1);
}

#[test]
fn given_two_enabled_global_admins_when_two_threads_delete_one_each_then_exactly_one_deletion_succeeds() {
    // GIVEN exactly two enabled global admins
    let s = sole_admin();
    let first = s.sole.user_id;
    let second = s.store.create_user("second", "hash", "global_admin").unwrap();

    // WHEN two threads, each with its own connection, delete one admin each at the same moment
    // Open both connections before the race: opening runs the bootstrap writes.
    let store_1 = make_store("sqlite", &s.db_path, &crate::support::initial_admin_password).unwrap();
    let store_2 = make_store("sqlite", &s.db_path, &crate::support::initial_admin_password).unwrap();
    let go = Arc::new(AtomicBool::new(false));
    let removed = Arc::new(AtomicI32::new(0));
    let refused = Arc::new(AtomicI32::new(0));
    let spawn_remove = |own: Arc<dyn Store>, id: i64| {
        let (go, removed, refused) = (Arc::clone(&go), Arc::clone(&removed), Arc::clone(&refused));
        std::thread::spawn(move || {
            while !go.load(Ordering::SeqCst) {
                std::thread::yield_now();
            }
            let mut result = 0;
            // Locked-database errors from the competing writer are retried.
            for _ in 0..200 {
                match own.delete_user(id, &UserScope::default()) {
                    Ok(value) => {
                        result = value;
                        break;
                    }
                    Err(StoreError::Failed(_) | StoreError::UniqueViolation(_)) => {
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                }
            }
            if result == 1 {
                removed.fetch_add(1, Ordering::SeqCst);
            } else if result == LAST_GLOBAL_ADMIN {
                refused.fetch_add(1, Ordering::SeqCst);
            }
        })
    };
    let t1 = spawn_remove(store_1, first);
    let t2 = spawn_remove(store_2, second);
    go.store(true, Ordering::SeqCst);
    t1.join().unwrap();
    t2.join().unwrap();

    // THEN exactly one deletion succeeds and one global admin remains
    assert_eq!(removed.load(Ordering::SeqCst), 1);
    assert_eq!(refused.load(Ordering::SeqCst), 1);
    let users = s.store.list_users().unwrap();
    assert_eq!(users.iter().filter(|user| user.role == "global_admin").count(), 1);
}

// ── API: editing users ───────────────────────────────────────────────────────

struct World {
    fx: ApiFixture,
    admin: HttpClient,
    group_a: i64,
    group_b: i64,
    user: i64,
}

fn world() -> World {
    // GIVEN a global admin and a group viewer
    let fx = ApiFixture::new();
    let admin = admin_client(&fx);
    let group_a = create_group(&admin, "A");
    let group_b = create_group(&admin, "B");
    let user = create_user(&admin, "carol", "group_viewer", &[group_a]);
    World {
        fx,
        admin,
        group_a,
        group_b,
        user,
    }
}

#[test]
fn given_a_global_admin_when_the_role_and_groups_are_changed_then_the_user_list_shows_the_new_values() {
    let w = world();
    // WHEN the admin changes the role and groups
    let status = put_user(
        &w.admin,
        w.user,
        &json!({ "role": "group_operator", "group_ids": [w.group_b] }),
    );
    // THEN the user list shows the new values
    assert_eq!(status, 200);
    let users = w.admin.get("/api/users", &[]).unwrap().json();
    let carol = users
        .as_array()
        .unwrap()
        .iter()
        .find(|user| user["username"] == "carol")
        .unwrap();
    assert_eq!(carol["role"], "group_operator");
    assert_eq!(carol["group_ids"], json!([w.group_b]));
}

#[test]
fn given_a_global_admin_when_a_global_role_is_given_then_it_is_accepted() {
    let w = world();
    // WHEN the admin gives the user a global role
    // THEN it is accepted
    assert_eq!(put_user(&w.admin, w.user, &json!({ "role": "global_viewer" })), 200);
    assert_eq!(find_user(w.fx.store.as_ref(), "carol").unwrap().role, "global_viewer");
}

#[test]
fn given_a_global_admin_when_the_legacy_role_name_is_used_then_it_is_stored_normalised() {
    let w = world();
    // WHEN the legacy role name is used
    // THEN it is stored in its normalised form
    assert_eq!(put_user(&w.admin, w.user, &json!({ "role": "operator" })), 200);
    assert_eq!(find_user(w.fx.store.as_ref(), "carol").unwrap().role, "global_operator");
}

#[test]
fn given_a_global_admin_when_the_request_is_malformed_then_each_case_is_refused_and_nothing_changes() {
    let w = world();
    // WHEN the request is malformed
    // THEN each case is a 400, or a 404 for an unknown group, and nothing changes
    assert_eq!(put_user(&w.admin, w.user, &json!({})), 400);
    assert_eq!(put_user(&w.admin, w.user, &json!({ "role": "emperor" })), 400);
    assert_eq!(put_user(&w.admin, w.user, &json!({ "group_ids": [999_999] })), 404);
    assert_eq!(put_user(&w.admin, w.user, &json!({ "group_ids": "A" })), 400);
    assert_eq!(find_user(w.fx.store.as_ref(), "carol").unwrap().role, "group_viewer");
    assert_eq!(groups_of(w.fx.store.as_ref(), w.user), vec![w.group_a]);
}

#[test]
fn given_a_global_admin_when_the_user_does_not_exist_then_the_request_is_a_404() {
    let w = world();
    // WHEN the user does not exist
    // THEN the request is a 404
    assert_eq!(put_user(&w.admin, 424_242, &json!({ "role": "group_viewer" })), 404);
}

#[test]
fn given_a_global_admin_when_the_target_is_the_built_in_admin_then_it_is_a_409_and_the_role_is_kept() {
    let w = world();
    // WHEN the target is the built-in admin
    let built_in = find_user(w.fx.store.as_ref(), "thewatcher").unwrap().user_id;
    // THEN the request is a 409 and the role is kept
    assert_eq!(put_user(&w.admin, built_in, &json!({ "role": "group_viewer" })), 409);
    assert_eq!(
        find_user(w.fx.store.as_ref(), "thewatcher").unwrap().role,
        "global_admin"
    );
}

struct Dave {
    _fx: ApiFixture,
    admin: HttpClient,
    user: i64,
    dave: HttpClient,
}

fn dave() -> Dave {
    // GIVEN a global operator who is signed in
    let fx = ApiFixture::new();
    let admin = admin_client(&fx);
    let user = create_user(&admin, "dave", "global_operator", &[]);
    let dave = sign_in(&fx, "dave", "password-for-dave");
    assert_eq!(session_role(&dave), "global_operator");
    Dave {
        _fx: fx,
        admin,
        user,
        dave,
    }
}

#[test]
fn given_a_signed_in_operator_when_the_admin_demotes_them_then_the_next_request_sees_the_new_role() {
    let d = dave();
    // WHEN the admin demotes the user
    assert_eq!(put_user(&d.admin, d.user, &json!({ "role": "group_viewer" })), 200);
    // THEN the next request on the same session sees the new role
    assert_eq!(session_role(&d.dave), "group_viewer");
}

#[test]
fn given_a_signed_in_operator_when_the_admin_disables_them_then_the_existing_session_stops_working() {
    let d = dave();
    // WHEN the admin disables the user
    assert_eq!(put_action(&d.admin, d.user, "disable"), 200);
    // THEN the existing session stops working
    assert_eq!(d.dave.get("/api/session", &[]).unwrap().status, 401);
}

struct Boss {
    fx: ApiFixture,
    boss: HttpClient,
    group_a: i64,
    group_b: i64,
    in_a: i64,
    in_b: i64,
    in_both: i64,
    global: i64,
}

fn boss() -> Boss {
    // GIVEN two groups, a group admin of A, and users in and outside A
    let fx = ApiFixture::new();
    let admin = admin_client(&fx);
    let group_a = create_group(&admin, "A");
    let group_b = create_group(&admin, "B");
    create_user(&admin, "boss-a", "group_admin", &[group_a]);
    let in_a = create_user(&admin, "in-a", "group_viewer", &[group_a]);
    let in_b = create_user(&admin, "in-b", "group_viewer", &[group_b]);
    let in_both = create_user(&admin, "in-both", "group_viewer", &[group_a, group_b]);
    let global = create_user(&admin, "global-op", "global_operator", &[group_a]);
    let boss = sign_in(&fx, "boss-a", "password-for-boss-a");
    Boss {
        fx,
        boss,
        group_a,
        group_b,
        in_a,
        in_b,
        in_both,
        global,
    }
}

#[test]
fn given_a_group_admin_when_a_group_scoped_role_is_set_for_a_user_in_their_group_then_it_is_accepted() {
    let b = boss();
    // WHEN they edit the role of a user who is only in their group
    // THEN a group-scoped role is accepted
    assert_eq!(put_user(&b.boss, b.in_a, &json!({ "role": "group_operator" })), 200);
    assert_eq!(find_user(b.fx.store.as_ref(), "in-a").unwrap().role, "group_operator");
}

#[test]
fn given_a_group_admin_when_a_global_role_is_set_for_a_user_in_their_group_then_it_is_refused() {
    let b = boss();
    // WHEN they edit the role of a user who is only in their group
    // THEN a global role is refused
    assert_eq!(put_user(&b.boss, b.in_a, &json!({ "role": "global_admin" })), 403);
    assert_eq!(find_user(b.fx.store.as_ref(), "in-a").unwrap().role, "group_viewer");
}

#[test]
fn given_a_group_admin_when_they_edit_a_user_outside_their_groups_then_the_request_is_refused() {
    let b = boss();
    // WHEN they edit a user outside their groups
    // THEN the request is refused
    assert_eq!(put_user(&b.boss, b.in_b, &json!({ "role": "group_operator" })), 403);
    assert_eq!(put_user(&b.boss, b.in_b, &json!({ "group_ids": [b.group_a] })), 403);
    assert_eq!(groups_of(b.fx.store.as_ref(), b.in_b), vec![b.group_b]);
}

#[test]
fn given_a_group_admin_when_they_edit_a_user_holding_a_global_role_then_the_request_is_refused() {
    let b = boss();
    // WHEN they edit a user holding a global role
    // THEN the request is refused even though the user is in their group
    assert_eq!(put_user(&b.boss, b.global, &json!({ "group_ids": [] })), 403);
    assert_eq!(put_user(&b.boss, b.global, &json!({ "role": "group_viewer" })), 403);
    assert_eq!(
        find_user(b.fx.store.as_ref(), "global-op").unwrap().role,
        "global_operator"
    );
}

#[test]
fn given_a_group_admin_when_they_assign_a_group_they_do_not_belong_to_then_the_request_is_refused() {
    let b = boss();
    // WHEN they assign a user to a group they do not belong to
    // THEN the request is refused
    assert_eq!(
        put_user(&b.boss, b.in_a, &json!({ "group_ids": [b.group_a, b.group_b] })),
        403
    );
    assert_eq!(groups_of(b.fx.store.as_ref(), b.in_a), vec![b.group_a]);
}

#[test]
fn given_a_group_admin_when_they_remove_a_user_from_their_group_then_only_their_own_group_is_touched() {
    let b = boss();
    // WHEN they remove a user from their group while the user is also in another
    assert_eq!(put_user(&b.boss, b.in_both, &json!({ "group_ids": [] })), 200);
    // THEN only their own group is touched
    assert_eq!(groups_of(b.fx.store.as_ref(), b.in_both), vec![b.group_b]);
}

#[test]
fn given_a_group_admin_when_they_change_the_role_of_a_user_in_another_group_too_then_it_is_refused() {
    let b = boss();
    // WHEN they change the role of a user who is also in another group
    // THEN the request is refused because it would reach beyond their groups
    assert_eq!(put_user(&b.boss, b.in_both, &json!({ "role": "group_operator" })), 403);
}

#[test]
fn given_a_group_admin_when_they_disable_enable_and_delete_a_user_only_in_their_group_then_each_succeeds() {
    let b = boss();
    // WHEN they disable, enable and delete a user who is only in their group
    // THEN each succeeds
    assert_eq!(put_action(&b.boss, b.in_a, "disable"), 200);
    assert!(find_user(b.fx.store.as_ref(), "in-a").unwrap().disabled);
    assert_eq!(put_action(&b.boss, b.in_a, "enable"), 200);
    assert!(!find_user(b.fx.store.as_ref(), "in-a").unwrap().disabled);
    assert_eq!(delete_user(&b.boss, b.in_a), 200);
    assert!(find_user(b.fx.store.as_ref(), "in-a").is_none());
}

#[test]
fn given_a_group_admin_when_they_act_on_users_beyond_their_groups_then_all_are_refused() {
    let b = boss();
    // WHEN they disable or delete users beyond their groups
    // THEN users outside, shared with another group, and global users are all refused
    for target in [b.in_b, b.in_both, b.global] {
        assert_eq!(put_action(&b.boss, target, "disable"), 403);
        assert_eq!(put_action(&b.boss, target, "enable"), 403);
        assert_eq!(delete_user(&b.boss, target), 403);
    }
    assert!(!find_user(b.fx.store.as_ref(), "in-b").unwrap().disabled);
    assert!(find_user(b.fx.store.as_ref(), "global-op").is_some());
}

#[test]
fn given_a_user_who_is_not_an_admin_when_they_try_to_edit_anyone_then_every_request_is_refused() {
    let b = boss();
    // WHEN a user who is not an admin tries to edit anyone
    let viewer = sign_in(&b.fx, "in-both", "password-for-in-both");
    // THEN every request is refused
    assert_eq!(put_user(&viewer, b.in_a, &json!({ "role": "group_operator" })), 403);
    assert_eq!(put_action(&viewer, b.in_a, "disable"), 403);
    assert_eq!(delete_user(&viewer, b.in_a), 403);
}

struct SoleApi {
    _dir: tempfile::TempDir,
    fx: ApiFixture,
    admin: HttpClient,
    sole_id: i64,
}

fn sole_api() -> SoleApi {
    // GIVEN a server whose only global admin is an ordinary account
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("users.db").to_string_lossy().into_owned();
    clear_built_in_flag(&db_path);
    let fx = ApiFixture::with_store(
        make_store("sqlite", &db_path, &crate::support::initial_admin_password).unwrap(),
        |_| {},
    );
    let admin = admin_client(&fx);
    let sole_id = find_user(fx.store.as_ref(), "thewatcher").unwrap().user_id;
    SoleApi {
        _dir: dir,
        fx,
        admin,
        sole_id,
    }
}

#[test]
fn given_the_only_global_admin_when_they_delete_disable_or_demote_themselves_then_each_is_a_409_and_the_account_is_unchanged()
 {
    let s = sole_api();
    // WHEN the admin deletes, disables or demotes themselves
    // THEN each request is a 409 and the account is unchanged
    assert_eq!(delete_user(&s.admin, s.sole_id), 409);
    assert_eq!(put_action(&s.admin, s.sole_id, "disable"), 409);
    assert_eq!(put_user(&s.admin, s.sole_id, &json!({ "role": "global_viewer" })), 409);
    let after = find_user(s.fx.store.as_ref(), "thewatcher").unwrap();
    assert!(!after.disabled);
    assert_eq!(after.role, "global_admin");
}

#[test]
fn given_a_second_global_admin_when_the_first_leaves_then_the_survivor_is_protected() {
    let s = sole_api();
    // WHEN a second global admin exists
    let second = create_user(&s.admin, "second", "global_admin", &[]);
    // THEN the first can leave, and the survivor is then protected
    assert_eq!(put_user(&s.admin, s.sole_id, &json!({ "role": "global_viewer" })), 200);
    let survivor = sign_in(&s.fx, "second", "password-for-second");
    assert_eq!(delete_user(&survivor, second), 409);
}

// ── Store: a group admin's scope is enforced inside the write ───────────────

struct Scoped {
    store: Arc<dyn Store>,
    scope: UserScope,
    group_a: i64,
    group_b: i64,
    group_c: i64,
    inside: i64,
    shared: i64,
    outside: i64,
    global: i64,
    nobody: i64,
}

fn scoped() -> Scoped {
    // GIVEN groups A and B, a scope limited to A, and users in and outside A
    let store = memory_store();
    let group_a = store.create_group("A").unwrap();
    let group_b = store.create_group("B").unwrap();
    let group_c = store.create_group("C").unwrap();
    let scope = UserScope {
        restricted: true,
        group_ids: vec![group_a],
    };
    let make = |name: &str, role: &str, groups: &[i64]| {
        let id = store.create_user(name, "hash", role).unwrap();
        if !groups.is_empty() {
            store.set_user_groups(id, groups).unwrap();
        }
        id
    };
    let inside = make("inside", "group_viewer", &[group_a]);
    let shared = make("shared", "group_viewer", &[group_a, group_b]);
    let outside = make("outside", "group_viewer", &[group_b]);
    let global = make("global", "global_operator", &[group_a]);
    let nobody = make("nobody", "group_viewer", &[]);
    Scoped {
        store,
        scope,
        group_a,
        group_b,
        group_c,
        inside,
        shared,
        outside,
        global,
        nobody,
    }
}

#[test]
fn given_a_scoped_admin_when_account_actions_target_a_user_inside_the_scope_then_disable_enable_and_delete_succeed() {
    let s = scoped();
    // WHEN the account actions target a user wholly inside the scope
    // THEN disable, enable and delete succeed
    assert_eq!(s.store.disable_user(s.inside, &s.scope).unwrap(), 1);
    assert!(find_user(s.store.as_ref(), "inside").unwrap().disabled);
    assert_eq!(s.store.enable_user(s.inside, &s.scope).unwrap(), 1);
    assert!(!find_user(s.store.as_ref(), "inside").unwrap().disabled);
    assert_eq!(s.store.delete_user(s.inside, &s.scope).unwrap(), 1);
}

#[test]
fn given_a_scoped_admin_when_account_actions_target_users_beyond_the_scope_then_each_is_out_of_scope() {
    let s = scoped();
    // WHEN the account actions target users beyond the scope
    // THEN each is refused as out of scope and nothing changes
    for target in [s.shared, s.outside, s.global, s.nobody] {
        assert_eq!(s.store.disable_user(target, &s.scope).unwrap(), OUT_OF_SCOPE);
        assert_eq!(s.store.enable_user(target, &s.scope).unwrap(), OUT_OF_SCOPE);
        assert_eq!(s.store.delete_user(target, &s.scope).unwrap(), OUT_OF_SCOPE);
    }
    assert!(!find_user(s.store.as_ref(), "shared").unwrap().disabled);
    assert!(find_user(s.store.as_ref(), "global").is_some());
}

#[test]
fn given_a_scoped_admin_when_an_unknown_user_is_targeted_then_the_result_is_zero_not_out_of_scope() {
    let s = scoped();
    // WHEN an unknown user is targeted
    // THEN the result is 0, not out of scope
    assert_eq!(s.store.disable_user(424_242, &s.scope).unwrap(), 0);
    assert_eq!(
        s.store.update_user_access(424_242, None, Some(&[]), &s.scope).unwrap(),
        0
    );
}

#[test]
fn given_a_scoped_admin_when_a_role_is_changed_then_a_group_role_is_allowed_inside_the_scope_and_a_global_role_is_not()
{
    let s = scoped();
    // WHEN a role is changed
    // THEN a group role is allowed inside the scope and a global role is not
    assert_eq!(
        s.store
            .update_user_access(s.inside, Some("global_admin"), None, &s.scope)
            .unwrap(),
        OUT_OF_SCOPE
    );
    assert_eq!(
        s.store
            .update_user_access(s.inside, Some("admin"), None, &s.scope)
            .unwrap(),
        OUT_OF_SCOPE
    );
    assert_eq!(
        s.store
            .update_user_access(s.inside, Some("group_operator"), None, &s.scope)
            .unwrap(),
        1
    );
    assert_eq!(find_user(s.store.as_ref(), "inside").unwrap().role, "group_operator");
}

#[test]
fn given_a_scoped_admin_when_the_target_is_shared_or_global_then_a_role_change_is_out_of_scope() {
    let s = scoped();
    // WHEN a role is changed
    // THEN a user who is also in another group, or holds a global role, is out of scope
    assert_eq!(
        s.store
            .update_user_access(s.shared, Some("group_operator"), None, &s.scope)
            .unwrap(),
        OUT_OF_SCOPE
    );
    assert_eq!(
        s.store
            .update_user_access(s.global, Some("group_viewer"), None, &s.scope)
            .unwrap(),
        OUT_OF_SCOPE
    );
    assert_eq!(find_user(s.store.as_ref(), "shared").unwrap().role, "group_viewer");
}

#[test]
fn given_a_scoped_admin_when_memberships_are_changed_then_only_the_scopes_own_groups_are_replaced() {
    let s = scoped();
    // WHEN memberships are changed
    // THEN only the scope's own groups are replaced and the others are kept
    assert_eq!(
        s.store.update_user_access(s.shared, None, Some(&[]), &s.scope).unwrap(),
        1
    );
    assert_eq!(groups_of(s.store.as_ref(), s.shared), vec![s.group_b]);
}

#[test]
fn given_a_scoped_admin_when_a_group_outside_the_scope_is_assigned_or_a_foreign_user_edited_then_it_is_refused() {
    let s = scoped();
    // WHEN memberships are changed
    // THEN assigning a group outside the scope, or editing a foreign user, is refused
    assert_eq!(
        s.store
            .update_user_access(s.inside, None, Some(&[s.group_a, s.group_b]), &s.scope)
            .unwrap(),
        OUT_OF_SCOPE
    );
    assert_eq!(
        s.store
            .update_user_access(s.outside, None, Some(&[s.group_a]), &s.scope)
            .unwrap(),
        OUT_OF_SCOPE
    );
    assert_eq!(
        s.store.update_user_access(s.global, None, Some(&[]), &s.scope).unwrap(),
        OUT_OF_SCOPE
    );
    assert_eq!(groups_of(s.store.as_ref(), s.inside), vec![s.group_a]);
    assert_eq!(groups_of(s.store.as_ref(), s.outside), vec![s.group_b]);
}

#[test]
fn given_a_target_moved_out_of_the_scope_when_scoped_writes_run_then_every_one_is_refused_against_the_fresh_state() {
    let s = scoped();
    // WHEN the target is moved out of the scope after the caller computed it
    s.store.set_user_groups(s.inside, &[s.group_b]).unwrap();
    // THEN every scoped write is refused against the fresh state
    assert_eq!(
        s.store
            .update_user_access(s.inside, Some("group_operator"), None, &s.scope)
            .unwrap(),
        OUT_OF_SCOPE
    );
    assert_eq!(
        s.store
            .update_user_access(s.inside, None, Some(&[s.group_a]), &s.scope)
            .unwrap(),
        OUT_OF_SCOPE
    );
    assert_eq!(s.store.disable_user(s.inside, &s.scope).unwrap(), OUT_OF_SCOPE);
    assert_eq!(s.store.delete_user(s.inside, &s.scope).unwrap(), OUT_OF_SCOPE);
    assert_eq!(find_user(s.store.as_ref(), "inside").unwrap().role, "group_viewer");
    assert_eq!(groups_of(s.store.as_ref(), s.inside), vec![s.group_b]);
}

#[test]
fn given_a_target_that_gained_a_group_when_memberships_are_merged_then_the_fresh_memberships_are_used() {
    let s = scoped();
    // WHEN the target gains another group after the caller read it
    s.store
        .set_user_groups(s.shared, &[s.group_a, s.group_b, s.group_c])
        .unwrap();
    // THEN the merge is computed from the fresh memberships, so the new group survives
    assert_eq!(
        s.store.update_user_access(s.shared, None, Some(&[]), &s.scope).unwrap(),
        1
    );
    assert_eq!(groups_of(s.store.as_ref(), s.shared), vec![s.group_b, s.group_c]);
}

// ── Creation is all or nothing (PR #203 review) ──────────────────────────────

#[test]
fn given_a_membership_table_that_fails_when_a_user_is_created_in_a_group_then_it_is_500_and_no_user_is_left_behind() {
    // GIVEN an admin, a group, and a file database whose membership table is dropped behind the API's back
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("fault.db");
    let store = make_store(
        "sqlite",
        &db_path.to_string_lossy(),
        &crate::support::initial_admin_password,
    )
    .unwrap();
    let fx = ApiFixture::with_store(store, |_| {});
    fx.add_user("admin", "global_admin", &[]);
    let group = fx.add_group("ops");
    rusqlite::Connection::open(&db_path)
        .unwrap()
        .execute_batch("DROP TABLE user_groups;")
        .unwrap();

    // WHEN a user is created in that group
    let reply = fx.request(
        "POST",
        "/api/users",
        "admin",
        Some(
            &json!({ "username": "half", "password": "half-password-1", "role": "group_viewer", "group_ids": [group] }),
        ),
    );

    // THEN the request fails and the user was not created without its groups
    assert_eq!(reply.status, 500);
    assert!(fx.store.get_user_by_username("half").unwrap().is_none());
}
