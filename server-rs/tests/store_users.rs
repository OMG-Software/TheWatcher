//! Built-in user guard and disabled-session tests, SEC-13 / SEC-14 (port of
//! `server_tests/store_user_guard_test.cpp`).
//!
//! Both backends must behave identically here: the bootstrap admin cannot be
//! disabled or deleted (Postgres previously lacked the guard and would
//! recreate the account with the public default password on the next
//! restart), disable/delete report affected rows so the API can 4xx no-ops,
//! and a disabled user's existing sessions must stop authenticating.

mod support;

use support::store_backend::store_scenarios;
use thewatcher_server::access::{GLOBAL_TENANT_ID, Level};
use thewatcher_server::store::{SessionRecord, Store, UserRecord};

/// Returns the user with `login` of the global tenant, or `None` when no such
/// user exists.
fn find_user(store: &dyn Store, login: &str) -> Option<UserRecord> {
    store
        .list_users(GLOBAL_TENANT_ID)
        .unwrap()
        .into_iter()
        .find(|user| user.login == login)
}

/// A user holding a live session, as the third scenario sets it up.
fn user_with_session(store: &dyn Store) -> (i64, SessionRecord) {
    let id = store
        .create_user(GLOBAL_TENANT_ID, "session-user@example.test", "hash", Level::Viewer)
        .unwrap()
        .expect("a free login");
    let session = SessionRecord {
        token: "guard-test-token".to_string(),
        user_id: id,
        created_at: 1000,
        expires_at: 999_999_999_999,
        ..SessionRecord::default()
    };
    store.create_session(&session).unwrap();
    assert!(store.get_session(&session.token, 2000).unwrap().is_some());
    (id, session)
}

store_scenarios! {
    given_a_tenant_when_a_user_is_created_in_it_then_the_user_and_its_group_are_stored(store) {
        // GIVEN the global tenant
        // WHEN an operator is created in it
        let user_id = store
            .create_user(GLOBAL_TENANT_ID, "gwen@example.test", "hash", Level::Operator)
            .unwrap()
            .expect("a free login");
        // THEN the user exists with exactly the operator group as its membership
        assert_eq!(find_user(store, "gwen@example.test").unwrap().user_id, user_id);
        let operators = store
            .list_groups(GLOBAL_TENANT_ID)
            .unwrap()
            .into_iter()
            .find(|group| group.level == Level::Operator)
            .unwrap()
            .group_id;
        assert_eq!(store.get_user_groups(user_id).unwrap(), [operators]);
    }

    given_a_tenant_that_does_not_exist_when_a_user_is_created_in_it_then_neither_the_user_nor_a_membership_is_stored(store) {
        // GIVEN no tenant 987654
        // WHEN a user is created in it
        let created = store.create_user(987_654, "ghost@example.test", "hash", Level::Viewer);
        // THEN the creation fails as a whole: there is no user left without its group
        assert!(created.is_err());
        assert!(find_user(store, "ghost@example.test").is_none());
        assert!(store.get_user_by_login("ghost@example.test").unwrap().is_none());
    }

    given_the_built_in_admin_when_it_is_disabled_then_no_rows_change_and_it_stays_enabled(store) {
        // GIVEN a store with the bootstrapped built-in admin
        let admin = find_user(store, "thewatcher").unwrap();
        assert!(admin.built_in);
        // WHEN disable_user is called for the built-in admin
        let affected = store.disable_user(admin.user_id, GLOBAL_TENANT_ID).unwrap();
        // THEN no rows change and the account stays enabled
        assert_eq!(affected, 0);
        let after = find_user(store, "thewatcher").unwrap();
        assert!(!after.disabled);
    }

    given_the_built_in_admin_when_it_is_deleted_then_no_rows_change_and_it_still_exists(store) {
        // GIVEN a store with the bootstrapped built-in admin
        let admin = find_user(store, "thewatcher").unwrap();
        assert!(admin.built_in);
        // WHEN delete_user is called for the built-in admin
        let affected = store.delete_user(admin.user_id, GLOBAL_TENANT_ID).unwrap();
        // THEN no rows change and the account still exists
        assert_eq!(affected, 0);
        assert!(find_user(store, "thewatcher").is_some());
    }

    given_a_regular_user_when_disabled_then_one_row_is_affected_and_the_flag_is_set(store) {
        // GIVEN a store with a regular user
        let id = store.create_user(GLOBAL_TENANT_ID, "ordinary@example.test", "hash", Level::Viewer).unwrap().unwrap();
        assert!(id > 0);
        // WHEN the user is disabled
        let affected = store.disable_user(id, GLOBAL_TENANT_ID).unwrap();
        // THEN one row is affected and the flag is set
        assert_eq!(affected, 1);
        assert!(find_user(store, "ordinary@example.test").unwrap().disabled);
    }

    given_a_regular_user_when_deleted_then_one_row_is_affected_and_the_account_is_gone(store) {
        // GIVEN a store with a regular user
        let id = store.create_user(GLOBAL_TENANT_ID, "ordinary@example.test", "hash", Level::Viewer).unwrap().unwrap();
        assert!(id > 0);
        // WHEN the user is deleted
        let affected = store.delete_user(id, GLOBAL_TENANT_ID).unwrap();
        // THEN one row is affected and the account is gone
        assert_eq!(affected, 1);
        assert!(find_user(store, "ordinary@example.test").is_none());
    }

    given_a_store_when_an_unknown_user_is_disabled_or_deleted_then_zero_rows_are_affected(store) {
        // GIVEN a store with a regular user
        store.create_user(GLOBAL_TENANT_ID, "ordinary@example.test", "hash", Level::Viewer).unwrap();
        // WHEN an unknown user id is disabled or deleted
        // THEN zero rows are affected for both
        assert_eq!(store.disable_user(999_999, GLOBAL_TENANT_ID).unwrap(), 0);
        assert_eq!(store.delete_user(999_999, GLOBAL_TENANT_ID).unwrap(), 0);
    }

    given_a_user_with_a_live_session_when_disabled_then_the_session_no_longer_authenticates(store) {
        // GIVEN a user holding a live session
        let (id, session) = user_with_session(store);
        // WHEN the user is disabled
        assert_eq!(store.disable_user(id, GLOBAL_TENANT_ID).unwrap(), 1);
        // THEN the session no longer authenticates
        assert!(store.get_session(&session.token, 2000).unwrap().is_none());
    }

    given_a_disabled_user_with_a_session_when_re_enabled_then_the_session_authenticates_again(store) {
        // GIVEN a user holding a live session who was disabled
        let (id, session) = user_with_session(store);
        assert_eq!(store.disable_user(id, GLOBAL_TENANT_ID).unwrap(), 1);
        // WHEN the user is re-enabled
        store.enable_user(id, GLOBAL_TENANT_ID).unwrap();
        // THEN the session authenticates again
        assert!(store.get_session(&session.token, 2000).unwrap().is_some());
    }
}
