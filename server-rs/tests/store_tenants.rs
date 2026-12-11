//! Tenants, their three groups, email logins and the tenant scope of every
//! record the store keeps (ADR-0018 to ADR-0023), against every backend.

mod support;

use support::store_backend::{db_path, store_scenarios};
use thewatcher_server::access::{BUILT_IN_ADMIN_LOGIN, GLOBAL_TENANT_ID, GLOBAL_TENANT_NAME, Level};
use thewatcher_server::store::sqlite::SqliteStore;
use thewatcher_server::store::{
    AgentRecord, AlertQuery, AlertRecord, BUILT_IN_ADMIN, BUILT_IN_TENANT, LAST_ADMIN, MaintenanceWindowRecord,
    NAME_TAKEN, NEWER_SCHEMA, NewTenant, OLDER_SCHEMA, ONLY_GROUP, OUT_OF_SCOPE, RunbookRecord, SCHEMA_VERSION,
    SCHEMA_VERSION_SETTING, SessionRecord, SilenceRecord, Store, TENANT_IN_USE, ViewRecord,
};

const HASH: &str = "not-a-real-hash";
const FAR_FUTURE_MS: i64 = 4_000_000_000_000;

fn new_tenant(store: &dyn Store, name: &str) -> i64 {
    store
        .create_tenant(name, 1)
        .expect("create the tenant")
        .expect("a free tenant name")
}

fn new_user(store: &dyn Store, tenant_id: i64, login: &str, level: Level) -> i64 {
    store
        .create_user(tenant_id, login, HASH, level)
        .expect("create the user")
        .expect("a free login")
}

fn group_of(store: &dyn Store, tenant_id: i64, level: Level) -> i64 {
    store
        .list_groups(tenant_id)
        .expect("list groups")
        .into_iter()
        .find(|group| group.level == level)
        .expect("every tenant has a group of each level")
        .group_id
}

fn level_of(store: &dyn Store, user_id: i64) -> Level {
    store
        .get_user(user_id)
        .expect("read the user")
        .expect("the user exists")
        .level
}

fn new_agent(store: &dyn Store, tenant_id: i64, agent_id: &str) {
    store
        .upsert_agent(&AgentRecord {
            agent_id: agent_id.to_string(),
            tenant_id,
            approved: true,
            ..AgentRecord::default()
        })
        .expect("store the agent");
}

fn session_for(store: &dyn Store, user_id: i64, token: &str) -> SessionRecord {
    store
        .create_session(&SessionRecord {
            token: token.to_string(),
            user_id,
            created_at: 1,
            expires_at: FAR_FUTURE_MS,
            ..SessionRecord::default()
        })
        .expect("create the session");
    store
        .get_session(token, 2)
        .expect("read the session")
        .expect("the session is live")
}

store_scenarios! {
    given_tenants_when_their_suspension_is_read_then_each_answers_its_flag_and_an_unknown_one_none(store) {
        // GIVEN an active tenant and a suspended one
        let active = new_tenant(store, "Active");
        let held = new_tenant(store, "Held");
        assert_eq!(store.set_tenant_suspended(held, true).unwrap(), 1);
        // WHEN their suspension is read, and an unknown tenant's
        // THEN each answers its flag, and the unknown tenant none
        assert_eq!(store.tenant_suspended(active).unwrap(), Some(false));
        assert_eq!(store.tenant_suspended(held).unwrap(), Some(true));
        assert_eq!(store.tenant_suspended(held + 1000).unwrap(), None);
    }

    given_a_new_tenant_and_its_first_admin_when_created_together_then_the_admin_is_its_admin_and_must_change_the_password(store) {
        // GIVEN a free tenant name and a free login
        // WHEN the tenant is created with its first admin
        let created = store
            .create_tenant_with_admin("Acme", "Boss@Acme.test", HASH, 7)
            .expect("create the tenant");
        // THEN the tenant has its three groups and the admin is in its admin group
        let NewTenant::Created { tenant_id, admin_user_id } = created else {
            panic!("a free name and login must be created: {created:?}");
        };
        let tenant = store.get_tenant(tenant_id).unwrap().expect("the tenant exists");
        assert_eq!(tenant.name, "Acme");
        assert!(!tenant.is_global);
        assert!(!tenant.suspended);
        assert_eq!(tenant.created_at, 7);
        assert_eq!(store.list_groups(tenant_id).unwrap().len(), 3);
        let admin = store.get_user(admin_user_id).unwrap().expect("the admin exists");
        assert_eq!(admin.tenant_id, tenant_id);
        assert_eq!(admin.login, "Boss@Acme.test");
        assert_eq!(admin.level, Level::Admin);
        assert_eq!(store.get_user_groups(admin_user_id).unwrap(), vec![group_of(store, tenant_id, Level::Admin)]);
        // AND the admin must set a new password at the first sign-in
        assert!(admin.password_change_required);
        // AND any password change clears that
        store.update_user_password(admin_user_id, "new-hash").unwrap();
        assert!(!store.get_user(admin_user_id).unwrap().unwrap().password_change_required);
    }

    given_a_taken_tenant_name_when_a_tenant_is_created_with_an_admin_then_it_is_refused_and_the_login_stays_free(store) {
        // GIVEN a tenant called Acme
        new_tenant(store, "Acme");
        // WHEN another tenant called Acme is created with an admin
        let created = store.create_tenant_with_admin("Acme", "boss@acme.test", HASH, 1).unwrap();
        // THEN it is refused for its name, and no user was created
        assert_eq!(created, NewTenant::NameTaken);
        assert!(store.get_user_by_login("boss@acme.test").unwrap().is_none());
        assert_eq!(store.list_tenants().unwrap().len(), 2);
    }

    given_a_taken_login_when_a_tenant_is_created_with_it_then_it_is_refused_and_no_tenant_is_left(store) {
        // GIVEN a user whose login another tenant's admin would take, in other capitals
        let one = new_tenant(store, "One");
        new_user(store, one, "boss@acme.test", Level::Viewer);
        // WHEN a tenant is created with that login for its admin
        let created = store.create_tenant_with_admin("Acme", "BOSS@acme.test", HASH, 1).unwrap();
        // THEN it is refused for the login, and the tenant was not created
        assert_eq!(created, NewTenant::LoginTaken);
        assert!(store.list_tenants().unwrap().iter().all(|tenant| tenant.name != "Acme"));
        // AND the built-in admin's login is refused the same way
        let created = store.create_tenant_with_admin("Acme", BUILT_IN_ADMIN_LOGIN, HASH, 1).unwrap();
        assert_eq!(created, NewTenant::LoginTaken);
    }

    given_tenants_when_one_is_renamed_then_only_a_free_name_is_taken(store) {
        // GIVEN two tenants
        let one = new_tenant(store, "One");
        new_tenant(store, "Two");
        // WHEN One is renamed to a free name, to Two's name, and to its own name
        let free = store.rename_tenant(one, "Uno").unwrap();
        let taken = store.rename_tenant(one, "Two").unwrap();
        let same = store.rename_tenant(one, "Uno").unwrap();
        // THEN only the free name and its own name are taken
        assert_eq!(free, 1);
        assert_eq!(taken, NAME_TAKEN);
        assert_eq!(same, 1);
        assert_eq!(store.get_tenant(one).unwrap().unwrap().name, "Uno");
        // AND an unknown tenant is 0, while the global tenant can be renamed
        assert_eq!(store.rename_tenant(999_999, "Ghost").unwrap(), 0);
        assert_eq!(store.rename_tenant(GLOBAL_TENANT_ID, "Head Office").unwrap(), 1);
        assert_eq!(store.get_tenant(GLOBAL_TENANT_ID).unwrap().unwrap().name, "Head Office");
    }

    given_a_tenant_with_a_signed_in_user_when_it_is_suspended_then_its_sessions_end_and_stay_ended_after_resume(store) {
        // GIVEN a tenant whose user is signed in
        let one = new_tenant(store, "One");
        let ann = new_user(store, one, "ann@one.test", Level::Admin);
        session_for(store, ann, "ann-token");
        // WHEN the tenant is suspended
        assert_eq!(store.set_tenant_suspended(one, true).unwrap(), 1);
        // THEN it reads as suspended, the session has ended, and no new one can start
        assert!(store.get_tenant(one).unwrap().unwrap().suspended);
        assert!(store.get_session("ann-token", 2).unwrap().is_none());
        let fresh = SessionRecord {
            token: "ann-fresh".to_string(),
            user_id: ann,
            created_at: 3,
            expires_at: FAR_FUTURE_MS,
            ..SessionRecord::default()
        };
        assert!(!store.create_session_if_credentials_current(&fresh, HASH).unwrap());
        // WHEN it is resumed
        assert_eq!(store.set_tenant_suspended(one, false).unwrap(), 1);
        // THEN the old session stays ended, and a new one can start
        assert!(!store.get_tenant(one).unwrap().unwrap().suspended);
        assert!(store.get_session("ann-token", 4).unwrap().is_none());
        assert!(store.create_session_if_credentials_current(&fresh, HASH).unwrap());
    }

    given_a_suspended_tenant_when_its_user_signs_in_changing_its_password_then_nothing_changes(store) {
        // GIVEN a user of a suspended tenant
        let one = new_tenant(store, "One");
        let ann = new_user(store, one, "ann@one.test", Level::Admin);
        assert_eq!(store.set_tenant_suspended(one, true).unwrap(), 1);
        let fresh = SessionRecord {
            token: "ann-fresh".to_string(),
            user_id: ann,
            created_at: 3,
            expires_at: FAR_FUTURE_MS,
            ..SessionRecord::default()
        };
        // WHEN it signs in with its current password and a new one
        let started = store
            .update_user_password_if_current_and_create_session(&fresh, HASH, "new-hash")
            .unwrap();
        // THEN no session starts and the password stays as it was
        assert_eq!(started, None);
        assert_eq!(store.get_user(ann).unwrap().unwrap().password_hash, HASH);
        assert!(store.get_session("ann-fresh", 4).unwrap().is_none());
        // WHEN the tenant is resumed and it signs in the same way
        assert_eq!(store.set_tenant_suspended(one, false).unwrap(), 1);
        let resumed = store
            .update_user_password_if_current_and_create_session(&fresh, HASH, "new-hash")
            .unwrap();
        // THEN the password changes and the session starts
        assert_eq!(resumed, Some(0));
        assert_eq!(store.get_user(ann).unwrap().unwrap().password_hash, "new-hash");
        assert!(store.get_session("ann-fresh", 5).unwrap().is_some());
    }

    given_the_global_tenant_when_it_is_suspended_or_deleted_then_it_is_refused(store) {
        // GIVEN the global tenant
        // WHEN it is suspended or deleted
        let suspended = store.set_tenant_suspended(GLOBAL_TENANT_ID, true).unwrap();
        let deleted = store.delete_tenant(GLOBAL_TENANT_ID).unwrap();
        // THEN both are refused and it is unchanged
        assert_eq!(suspended, BUILT_IN_TENANT);
        assert_eq!(deleted, BUILT_IN_TENANT);
        assert!(!store.get_tenant(GLOBAL_TENANT_ID).unwrap().unwrap().suspended);
        // AND an unknown tenant is 0 for both
        assert_eq!(store.set_tenant_suspended(999_999, true).unwrap(), 0);
        assert_eq!(store.delete_tenant(999_999).unwrap(), 0);
    }

    given_an_active_tenant_or_a_suspended_one_with_agents_when_it_is_deleted_then_it_is_refused_and_kept(store) {
        // GIVEN an active tenant, and a suspended one with an agent
        let active = new_tenant(store, "Active");
        let fleet = new_tenant(store, "Fleet");
        new_agent(store, fleet, "fleet-host");
        assert_eq!(store.set_tenant_suspended(fleet, true).unwrap(), 1);
        // WHEN each is deleted
        let active_result = store.delete_tenant(active).unwrap();
        let fleet_result = store.delete_tenant(fleet).unwrap();
        // THEN both are refused as in use, and both are still there
        assert_eq!(active_result, TENANT_IN_USE);
        assert_eq!(fleet_result, TENANT_IN_USE);
        assert!(store.get_tenant(active).unwrap().is_some());
        assert!(store.get_tenant(fleet).unwrap().is_some());
        assert!(store.get_agent("fleet-host").unwrap().is_some());
    }

    given_a_suspended_tenant_without_agents_when_it_is_deleted_then_everything_it_owned_goes_and_its_logins_are_free(store) {
        // GIVEN a suspended tenant with a user, a view, a silence, a window and a runbook,
        // and another tenant with the same kinds of record
        let doomed = new_tenant(store, "Doomed");
        let kept = new_tenant(store, "Kept");
        for tenant_id in [doomed, kept] {
            let owner = new_user(store, tenant_id, &format!("owner{tenant_id}@x.test"), Level::Admin);
            store
                .create_view(&ViewRecord {
                    tenant_id,
                    name: "view".to_string(),
                    owner_user_id: owner,
                    is_public: true,
                    created_at: 1,
                    ..ViewRecord::default()
                })
                .unwrap();
            store
                .create_silence(&SilenceRecord {
                    tenant_id,
                    agent_id: "*".to_string(),
                    indicator: "*".to_string(),
                    until_ms: FAR_FUTURE_MS,
                    created_at: 1,
                    ..SilenceRecord::default()
                })
                .unwrap();
            store
                .create_maintenance_window(&MaintenanceWindowRecord {
                    tenant_id,
                    agent_id: "*".to_string(),
                    start_ms: 1,
                    end_ms: FAR_FUTURE_MS,
                    created_at: 1,
                    ..MaintenanceWindowRecord::default()
                })
                .unwrap();
            store
                .create_runbook(&RunbookRecord {
                    tenant_id,
                    indicator: "*".to_string(),
                    status: "red".to_string(),
                    url: "https://runbooks.test/".to_string(),
                    ..RunbookRecord::default()
                })
                .unwrap();
        }
        let doomed_owner = store.get_user_by_login(&format!("owner{doomed}@x.test")).unwrap().unwrap().user_id;
        session_for(store, doomed_owner, "doomed-token");
        assert_eq!(store.set_tenant_suspended(doomed, true).unwrap(), 1);
        // WHEN the suspended tenant is deleted
        let result = store.delete_tenant(doomed).unwrap();
        // THEN it and everything it owned are gone
        assert_eq!(result, 1);
        assert!(store.get_tenant(doomed).unwrap().is_none());
        assert!(store.list_groups(doomed).unwrap().is_empty());
        assert!(store.list_users(doomed).unwrap().is_empty());
        assert!(store.get_user(doomed_owner).unwrap().is_none());
        assert!(store.list_views(doomed, doomed_owner).unwrap().is_empty());
        assert!(store.list_silences(doomed).unwrap().is_empty());
        assert!(store.list_maintenance_windows(doomed).unwrap().is_empty());
        assert!(store.list_runbooks(doomed).unwrap().is_empty());
        // AND its logins are free again
        new_user(store, kept, &format!("owner{doomed}@x.test"), Level::Viewer);
        // AND the other tenant kept all of its records
        let kept_owner = store.get_user_by_login(&format!("owner{kept}@x.test")).unwrap().unwrap().user_id;
        assert_eq!(store.list_views(kept, kept_owner).unwrap().len(), 1);
        assert_eq!(store.list_silences(kept).unwrap().len(), 1);
        assert_eq!(store.list_maintenance_windows(kept).unwrap().len(), 1);
        assert_eq!(store.list_runbooks(kept).unwrap().len(), 1);
    }

    given_tenants_with_agents_and_users_when_listed_then_each_carries_its_counts(store) {
        // GIVEN a tenant with two agents and one user, and one with neither
        let busy = new_tenant(store, "Busy");
        let empty = new_tenant(store, "Empty");
        new_agent(store, busy, "busy-1");
        new_agent(store, busy, "busy-2");
        new_user(store, busy, "ann@busy.test", Level::Viewer);
        // WHEN the tenants are listed and read one by one
        let listed = store.list_tenants().unwrap();
        let busy_read = store.get_tenant(busy).unwrap().unwrap();
        // THEN each carries its agent and user counts
        let counts = |tenant_id: i64| {
            let tenant = listed.iter().find(|tenant| tenant.tenant_id == tenant_id).expect("listed");
            (tenant.agent_count, tenant.user_count)
        };
        assert_eq!(counts(busy), (2, 1));
        assert_eq!(counts(empty), (0, 0));
        assert_eq!(counts(GLOBAL_TENANT_ID), (0, 1));
        assert_eq!((busy_read.agent_count, busy_read.user_count), (2, 1));
    }

    given_users_in_several_tenants_when_every_user_is_listed_then_each_tenant_s_users_are_there(store) {
        // GIVEN users in two tenants besides the built-in admin
        let one = new_tenant(store, "One");
        let two = new_tenant(store, "Two");
        new_user(store, one, "bob@one.test", Level::Operator);
        new_user(store, two, "amy@two.test", Level::Viewer);
        // WHEN every user on the server is listed
        let users = store.list_all_users().unwrap();
        // THEN each appears once with its tenant, ordered by tenant and then login
        let listed: Vec<(i64, &str)> = users.iter().map(|user| (user.tenant_id, user.login.as_str())).collect();
        assert_eq!(
            listed,
            vec![(GLOBAL_TENANT_ID, BUILT_IN_ADMIN_LOGIN), (one, "bob@one.test"), (two, "amy@two.test")]
        );
    }

    given_a_new_database_when_it_is_opened_then_it_records_the_schema_version_of_this_build(store) {
        // GIVEN a store opened on a new database
        // WHEN its schema version is read
        let version = store.get_setting(SCHEMA_VERSION_SETTING, "").expect("read the schema version");
        // THEN it is the version this build makes
        assert_eq!(version, SCHEMA_VERSION.to_string());
    }

    given_a_new_database_when_opened_then_it_holds_the_global_tenant_its_groups_and_the_built_in_admin(store) {
        // GIVEN a database opened for the first time
        // WHEN its tenants, groups and the built-in admin are read
        let tenants = store.list_tenants().unwrap();
        let groups = store.list_groups(GLOBAL_TENANT_ID).unwrap();
        let admin = store.get_user_by_login(BUILT_IN_ADMIN_LOGIN).unwrap().expect("the built-in admin exists");
        // THEN there is one tenant, the global one, with a group of each level
        assert_eq!(tenants.len(), 1);
        assert_eq!(tenants[0].tenant_id, GLOBAL_TENANT_ID);
        assert_eq!(tenants[0].name, GLOBAL_TENANT_NAME);
        assert!(tenants[0].is_global);
        assert!(!tenants[0].suspended);
        let levels: Vec<Level> = groups.iter().map(|group| group.level).collect();
        assert_eq!(levels, vec![Level::Viewer, Level::Operator, Level::Admin]);
        assert!(groups.iter().all(|group| group.tenant_id == GLOBAL_TENANT_ID));
        // AND the built-in admin is the global tenant's, in its admin group only
        assert_eq!(admin.tenant_id, GLOBAL_TENANT_ID);
        assert!(admin.built_in);
        assert_eq!(admin.level, Level::Admin);
        assert_eq!(
            store.get_user_groups(admin.user_id).unwrap(),
            vec![group_of(store, GLOBAL_TENANT_ID, Level::Admin)]
        );
    }

    given_a_tenant_name_when_it_is_created_twice_then_the_second_is_refused_and_the_first_has_its_groups(store) {
        // GIVEN a tenant "Acme"
        let acme = new_tenant(store, "Acme");
        // WHEN another tenant named "Acme" is created
        let again = store.create_tenant("Acme", 2).unwrap();
        // THEN it is refused, and the first tenant is not global and has its three groups
        assert_eq!(again, None);
        assert_ne!(acme, GLOBAL_TENANT_ID);
        let tenant = store.get_tenant(acme).unwrap().expect("the tenant exists");
        assert_eq!(tenant.name, "Acme");
        assert!(!tenant.is_global);
        assert_eq!(store.list_groups(acme).unwrap().len(), 3);
        assert_eq!(store.list_tenants().unwrap().len(), 2);
    }

    given_a_user_when_looked_up_with_other_capitals_then_it_is_found_and_its_login_is_kept_as_typed(store) {
        // GIVEN a user created as "Ann.Lee@Example.com"
        let tenant = new_tenant(store, "Acme");
        let ann = new_user(store, tenant, "Ann.Lee@Example.com", Level::Operator);
        // WHEN it is looked up as "ann.lee@example.COM"
        let found = store.get_user_by_login("ann.lee@example.COM").unwrap().expect("found by its lower case");
        // THEN it is the same user, with the login as typed and the level of its group
        assert_eq!(found.user_id, ann);
        assert_eq!(found.login, "Ann.Lee@Example.com");
        assert_eq!(found.tenant_id, tenant);
        assert_eq!(found.level, Level::Operator);
        // AND a login that differs in more than capitals is another login
        assert!(store.get_user_by_login("annlee@example.com").unwrap().is_none());
    }

    given_a_login_taken_in_one_tenant_when_another_tenant_creates_it_then_it_is_refused(store) {
        // GIVEN bob@example.com in tenant One
        let one = new_tenant(store, "One");
        let two = new_tenant(store, "Two");
        new_user(store, one, "bob@example.com", Level::Viewer);
        // WHEN tenant Two creates BOB@example.com
        let created = store.create_user(two, "BOB@example.com", HASH, Level::Admin).unwrap();
        // THEN it is refused: one address is one account on the server (ADR-0020)
        assert_eq!(created, None);
        assert!(store.list_users(two).unwrap().is_empty());
    }

    given_users_of_two_tenants_when_one_tenant_lists_then_it_sees_only_its_own(store) {
        // GIVEN a user in each of two tenants
        let one = new_tenant(store, "One");
        let two = new_tenant(store, "Two");
        new_user(store, one, "a@one.test", Level::Viewer);
        new_user(store, two, "b@two.test", Level::Viewer);
        // WHEN tenant One's users are listed
        let logins: Vec<String> = store.list_users(one).unwrap().into_iter().map(|user| user.login).collect();
        // THEN only its own user is listed
        assert_eq!(logins, vec!["a@one.test".to_string()]);
    }

    given_a_viewer_when_added_to_the_operator_group_then_its_level_is_the_highest_of_its_groups(store) {
        // GIVEN a viewer
        let tenant = new_tenant(store, "Acme");
        let user = new_user(store, tenant, "v@acme.test", Level::Viewer);
        // WHEN it is put in the operator group, twice
        let operators = group_of(store, tenant, Level::Operator);
        assert_eq!(store.add_group_member(tenant, operators, user).unwrap(), 1);
        assert_eq!(store.add_group_member(tenant, operators, user).unwrap(), 1);
        // THEN it is in both groups and its level is operator
        assert_eq!(store.get_user_groups(user).unwrap().len(), 2);
        assert_eq!(level_of(store, user), Level::Operator);
    }

    given_a_user_when_its_last_group_is_taken_away_then_it_is_put_in_viewer(store) {
        // GIVEN an operator in the operator group only
        let tenant = new_tenant(store, "Acme");
        let user = new_user(store, tenant, "o@acme.test", Level::Operator);
        let operators = group_of(store, tenant, Level::Operator);
        // WHEN it is taken out of the operator group
        let result = store.remove_group_member(tenant, operators, user).unwrap();
        // THEN it is in the viewer group instead (ADR-0019)
        assert_eq!(result, 1);
        assert_eq!(store.get_user_groups(user).unwrap(), vec![group_of(store, tenant, Level::Viewer)]);
        assert_eq!(level_of(store, user), Level::Viewer);
    }

    given_a_user_in_viewer_only_when_viewer_is_taken_away_then_it_is_refused(store) {
        // GIVEN a viewer in the viewer group only
        let tenant = new_tenant(store, "Acme");
        let user = new_user(store, tenant, "v@acme.test", Level::Viewer);
        let viewers = group_of(store, tenant, Level::Viewer);
        // WHEN it is taken out of the viewer group
        let result = store.remove_group_member(tenant, viewers, user).unwrap();
        // THEN it is refused and the user keeps its group
        assert_eq!(result, ONLY_GROUP);
        assert_eq!(store.get_user_groups(user).unwrap(), vec![viewers]);
    }

    given_a_user_in_two_groups_when_one_is_taken_away_then_it_keeps_the_other(store) {
        // GIVEN a user in viewer and admin, beside another admin
        let tenant = new_tenant(store, "Acme");
        new_user(store, tenant, "other-admin@acme.test", Level::Admin);
        let user = new_user(store, tenant, "u@acme.test", Level::Viewer);
        let viewers = group_of(store, tenant, Level::Viewer);
        let admins = group_of(store, tenant, Level::Admin);
        store.add_group_member(tenant, admins, user).unwrap();
        // WHEN viewer is taken away
        assert_eq!(store.remove_group_member(tenant, viewers, user).unwrap(), 1);
        // THEN it is in admin only
        assert_eq!(store.get_user_groups(user).unwrap(), vec![admins]);
        assert_eq!(level_of(store, user), Level::Admin);
        // AND taking away a group it is not in changes nothing
        assert_eq!(store.remove_group_member(tenant, viewers, user).unwrap(), 1);
        assert_eq!(store.get_user_groups(user).unwrap(), vec![admins]);
    }

    given_a_tenants_only_admin_when_it_would_be_removed_then_every_way_is_refused(store) {
        // GIVEN a tenant whose only enabled admin is "boss"
        let tenant = new_tenant(store, "Acme");
        let boss = new_user(store, tenant, "boss@acme.test", Level::Admin);
        let admins = group_of(store, tenant, Level::Admin);
        // WHEN boss is taken out of admin, disabled or deleted
        // THEN each is refused, and boss is unchanged
        assert_eq!(store.remove_group_member(tenant, admins, boss).unwrap(), LAST_ADMIN);
        assert_eq!(store.disable_user(boss, tenant).unwrap(), LAST_ADMIN);
        assert_eq!(store.disable_user_and_revoke_sessions(boss, tenant).unwrap(), LAST_ADMIN);
        assert_eq!(store.delete_user(boss, tenant).unwrap(), LAST_ADMIN);
        let after = store.get_user(boss).unwrap().expect("boss still exists");
        assert!(!after.disabled);
        assert_eq!(after.level, Level::Admin);
    }

    given_a_second_enabled_admin_when_the_first_is_removed_then_it_succeeds(store) {
        // GIVEN two enabled admins of one tenant, and a disabled one
        let tenant = new_tenant(store, "Acme");
        let first = new_user(store, tenant, "first@acme.test", Level::Admin);
        let second = new_user(store, tenant, "second@acme.test", Level::Admin);
        let admins = group_of(store, tenant, Level::Admin);
        // WHEN the first is taken out of admin
        assert_eq!(store.remove_group_member(tenant, admins, first).unwrap(), 1);
        // THEN it views, and the second is now the last admin
        assert_eq!(level_of(store, first), Level::Viewer);
        assert_eq!(store.disable_user(second, tenant).unwrap(), LAST_ADMIN);
        // AND a disabled admin does not count as one
        store.add_group_member(tenant, admins, first).unwrap();
        assert_eq!(store.disable_user(first, tenant).unwrap(), 1);
        assert_eq!(store.remove_group_member(tenant, admins, second).unwrap(), LAST_ADMIN);
    }

    given_the_last_admin_of_one_tenant_when_another_tenant_has_admins_then_it_is_still_the_last(store) {
        // GIVEN one admin in tenant One and two in tenant Two
        let one = new_tenant(store, "One");
        let two = new_tenant(store, "Two");
        let lonely = new_user(store, one, "lonely@one.test", Level::Admin);
        new_user(store, two, "x@two.test", Level::Admin);
        new_user(store, two, "y@two.test", Level::Admin);
        // WHEN tenant One's admin is disabled
        // THEN it is refused: the rule counts each tenant's own admins
        assert_eq!(store.disable_user(lonely, one).unwrap(), LAST_ADMIN);
    }

    given_the_built_in_admin_when_it_is_taken_out_of_admin_then_it_is_refused_even_beside_other_admins(store) {
        // GIVEN the built-in admin and a second global admin
        let builtin = store.get_user_by_login(BUILT_IN_ADMIN_LOGIN).unwrap().unwrap().user_id;
        new_user(store, GLOBAL_TENANT_ID, "second@global.test", Level::Admin);
        let admins = group_of(store, GLOBAL_TENANT_ID, Level::Admin);
        // WHEN the built-in admin is taken out of admin, disabled or deleted
        // THEN leaving admin is refused, and disabling or deleting it changes nothing (0)
        assert_eq!(store.remove_group_member(GLOBAL_TENANT_ID, admins, builtin).unwrap(), BUILT_IN_ADMIN);
        assert_eq!(store.disable_user(builtin, GLOBAL_TENANT_ID).unwrap(), 0);
        assert_eq!(store.delete_user(builtin, GLOBAL_TENANT_ID).unwrap(), 0);
        assert_eq!(level_of(store, builtin), Level::Admin);
    }

    given_another_tenants_user_or_group_when_changed_then_it_is_out_of_scope_and_unchanged(store) {
        // GIVEN tenant One, and tenant Two with a user
        let one = new_tenant(store, "One");
        let two = new_tenant(store, "Two");
        let stranger = new_user(store, two, "s@two.test", Level::Viewer);
        let one_operators = group_of(store, one, Level::Operator);
        let two_operators = group_of(store, two, Level::Operator);
        // WHEN tenant One changes tenant Two's user or groups
        // THEN each change is out of scope
        assert_eq!(store.add_group_member(one, one_operators, stranger).unwrap(), OUT_OF_SCOPE);
        assert_eq!(store.add_group_member(one, two_operators, stranger).unwrap(), OUT_OF_SCOPE);
        assert_eq!(store.remove_group_member(one, two_operators, stranger).unwrap(), OUT_OF_SCOPE);
        assert_eq!(store.disable_user(stranger, one).unwrap(), OUT_OF_SCOPE);
        assert_eq!(store.disable_user_and_revoke_sessions(stranger, one).unwrap(), OUT_OF_SCOPE);
        assert_eq!(store.enable_user(stranger, one).unwrap(), OUT_OF_SCOPE);
        assert_eq!(store.enable_user_and_revoke_sessions(stranger, one).unwrap(), Some(OUT_OF_SCOPE));
        assert_eq!(store.delete_user(stranger, one).unwrap(), OUT_OF_SCOPE);
        // AND the user is as it was
        let after = store.get_user(stranger).unwrap().expect("still exists");
        assert!(!after.disabled);
        assert_eq!(after.level, Level::Viewer);
    }

    given_unknown_ids_when_memberships_or_accounts_change_then_nothing_is_found(store) {
        // GIVEN a tenant with a user
        let tenant = new_tenant(store, "Acme");
        let user = new_user(store, tenant, "u@acme.test", Level::Viewer);
        let viewers = group_of(store, tenant, Level::Viewer);
        // WHEN an unknown group or user is named
        // THEN nothing is found (0)
        assert_eq!(store.add_group_member(tenant, 999_999, user).unwrap(), 0);
        assert_eq!(store.add_group_member(tenant, viewers, 999_999).unwrap(), 0);
        assert_eq!(store.remove_group_member(tenant, viewers, 999_999).unwrap(), 0);
        assert_eq!(store.disable_user(999_999, tenant).unwrap(), 0);
        assert_eq!(store.delete_user(999_999, tenant).unwrap(), 0);
        assert_eq!(store.enable_user_and_revoke_sessions(999_999, tenant).unwrap(), None);
    }

    given_a_session_when_read_then_it_carries_its_users_login_tenant_and_current_level(store) {
        // GIVEN a viewer of tenant Acme with a session
        let tenant = new_tenant(store, "Acme");
        let user = new_user(store, tenant, "Vic@Acme.test", Level::Viewer);
        let session = session_for(store, user, "tenant-session");
        // THEN the session carries the login, the tenant and the level
        assert_eq!(session.login, "Vic@Acme.test");
        assert_eq!(session.tenant_id, tenant);
        assert!(!session.global);
        assert_eq!(session.level, Level::Viewer);
        // WHEN the user is put in the admin group
        store.add_group_member(tenant, group_of(store, tenant, Level::Admin), user).unwrap();
        // THEN the same session reads as admin at once
        let reread = store.get_session("tenant-session", 3).unwrap().expect("still live");
        assert_eq!(reread.level, Level::Admin);
        // AND a global tenant's session says so
        let builtin = store.get_user_by_login(BUILT_IN_ADMIN_LOGIN).unwrap().unwrap().user_id;
        let global = session_for(store, builtin, "global-session");
        assert!(global.global);
        assert_eq!(global.tenant_id, GLOBAL_TENANT_ID);
        assert_eq!(global.level, Level::Admin);
    }

    given_an_agent_of_one_tenant_when_it_is_upserted_with_another_tenant_then_it_keeps_its_first(store) {
        // GIVEN an agent of tenant One
        let one = new_tenant(store, "One");
        let two = new_tenant(store, "Two");
        new_agent(store, one, "agent-1");
        // WHEN it is upserted again naming tenant Two (a reconnect or heartbeat)
        new_agent(store, two, "agent-1");
        // THEN it is still tenant One's: an agent's tenant is set once (ADR-0021)
        assert_eq!(store.get_agent("agent-1").unwrap().unwrap().tenant_id, one);
    }

    given_alerts_of_two_tenants_when_one_tenant_queries_then_it_gets_only_its_agents_alerts(store) {
        // GIVEN an alert on an agent of each of two tenants
        let one = new_tenant(store, "One");
        let two = new_tenant(store, "Two");
        new_agent(store, one, "agent-1");
        new_agent(store, two, "agent-2");
        for agent_id in ["agent-1", "agent-2"] {
            store
                .insert_alert(&AlertRecord {
                    agent_id: agent_id.to_string(),
                    indicator: "cpu".to_string(),
                    old_status: "green".to_string(),
                    new_status: "red".to_string(),
                    created_at: 10,
                    ..AlertRecord::default()
                })
                .unwrap();
        }
        // WHEN tenant One's alerts are queried, and then every tenant's
        let ones = store.query_alerts(&AlertQuery { tenant_id: one, ..AlertQuery::default() }).unwrap();
        let all = store.query_alerts(&AlertQuery::default()).unwrap();
        // THEN tenant One sees its own alert only, and no tenant filter sees both
        assert_eq!(ones.len(), 1);
        assert_eq!(ones[0].agent_id, "agent-1");
        assert_eq!(all.len(), 2);
    }

    given_silences_windows_and_runbooks_of_two_tenants_when_one_tenant_lists_then_it_sees_only_its_own(store) {
        // GIVEN a silence, a maintenance window and a runbook in each of two tenants
        let one = new_tenant(store, "One");
        let two = new_tenant(store, "Two");
        for (tenant_id, reason) in [(one, "one"), (two, "two")] {
            store
                .create_silence(&SilenceRecord {
                    tenant_id,
                    agent_id: "*".to_string(),
                    indicator: "*".to_string(),
                    reason: reason.to_string(),
                    until_ms: FAR_FUTURE_MS,
                    created_at: 1,
                    ..SilenceRecord::default()
                })
                .unwrap();
            store
                .create_maintenance_window(&MaintenanceWindowRecord {
                    tenant_id,
                    agent_id: "*".to_string(),
                    start_ms: 1,
                    end_ms: FAR_FUTURE_MS,
                    reason: reason.to_string(),
                    created_at: 1,
                    ..MaintenanceWindowRecord::default()
                })
                .unwrap();
            store
                .create_runbook(&RunbookRecord {
                    tenant_id,
                    indicator: "*".to_string(),
                    status: "red".to_string(),
                    url: format!("https://runbooks.test/{reason}"),
                    notes: reason.to_string(),
                    ..RunbookRecord::default()
                })
                .unwrap();
        }
        // WHEN tenant One lists each
        let silences = store.list_silences(one).unwrap();
        let windows = store.list_maintenance_windows(one).unwrap();
        let runbooks = store.list_runbooks(one).unwrap();
        // THEN each list holds tenant One's record only
        assert_eq!(silences.iter().map(|s| s.reason.as_str()).collect::<Vec<_>>(), vec!["one"]);
        assert_eq!(windows.iter().map(|w| w.reason.as_str()).collect::<Vec<_>>(), vec!["one"]);
        assert_eq!(runbooks.iter().map(|r| r.notes.as_str()).collect::<Vec<_>>(), vec!["one"]);
        // AND each record read by its id names its tenant
        assert_eq!(store.get_silence(silences[0].silence_id).unwrap().unwrap().tenant_id, one);
        assert_eq!(store.get_maintenance_window(windows[0].window_id).unwrap().unwrap().tenant_id, one);
        assert_eq!(store.get_runbook_by_id(runbooks[0].runbook_id).unwrap().unwrap().tenant_id, one);
        // AND the engine's list of active windows holds both, each with its tenant
        let mut active: Vec<i64> = store.active_maintenance_windows(2).unwrap().iter().map(|w| w.tenant_id).collect();
        active.sort_unstable();
        assert_eq!(active, vec![one, two]);
    }

    given_a_star_silence_in_one_tenant_when_another_tenants_agent_is_checked_then_it_is_not_silenced(store) {
        // GIVEN a "*" silence in tenant One, and an agent in each tenant
        let one = new_tenant(store, "One");
        let two = new_tenant(store, "Two");
        new_agent(store, one, "agent-1");
        new_agent(store, two, "agent-2");
        store
            .create_silence(&SilenceRecord {
                tenant_id: one,
                agent_id: "*".to_string(),
                indicator: "*".to_string(),
                until_ms: FAR_FUTURE_MS,
                created_at: 1,
                ..SilenceRecord::default()
            })
            .unwrap();
        // WHEN each agent's cpu is checked
        // THEN only tenant One's agent is silenced
        assert!(store.is_silenced("agent-1", "cpu", 2).unwrap());
        assert!(!store.is_silenced("agent-2", "cpu", 2).unwrap());
    }

    given_generic_runbooks_in_two_tenants_when_an_agent_needs_one_then_only_its_tenants_runbook_is_offered(store) {
        // GIVEN a generic red cpu runbook in each of two tenants, and an agent of tenant Two
        let one = new_tenant(store, "One");
        let two = new_tenant(store, "Two");
        new_agent(store, two, "agent-2");
        for (tenant_id, url) in [(one, "https://one.test/cpu"), (two, "https://two.test/cpu")] {
            store
                .create_runbook(&RunbookRecord {
                    tenant_id,
                    indicator: "cpu".to_string(),
                    status: "red".to_string(),
                    url: url.to_string(),
                    ..RunbookRecord::default()
                })
                .unwrap();
        }
        // WHEN the agent's red cpu alert looks for a runbook
        let candidates = store.get_runbook_candidates("agent-2", "cpu", "red").unwrap();
        // THEN only its tenant's runbook is offered (SEC-11)
        assert_eq!(candidates.iter().map(|r| r.url.as_str()).collect::<Vec<_>>(), vec!["https://two.test/cpu"]);
    }

    given_private_and_public_views_in_two_tenants_when_a_user_lists_then_it_sees_its_own_and_its_tenants_public_ones(store) {
        // GIVEN in tenant One: Ann's private view, Bob's private and public views;
        //   in tenant Two: a public view
        let one = new_tenant(store, "One");
        let two = new_tenant(store, "Two");
        let ann = new_user(store, one, "ann@one.test", Level::Operator);
        let bob = new_user(store, one, "bob@one.test", Level::Operator);
        let zed = new_user(store, two, "zed@two.test", Level::Operator);
        for (tenant_id, owner_user_id, name, is_public) in [
            (one, ann, "ann-private", false),
            (one, bob, "bob-private", false),
            (one, bob, "bob-public", true),
            (two, zed, "zed-public", true),
        ] {
            store
                .create_view(&ViewRecord {
                    tenant_id,
                    name: name.to_string(),
                    owner_user_id,
                    is_public,
                    created_at: 1,
                    ..ViewRecord::default()
                })
                .unwrap();
        }
        // WHEN Ann lists her tenant's views
        let views = store.list_views(one, ann).unwrap();
        // THEN she sees her own and tenant One's public one, with their owners' logins
        let names: Vec<&str> = views.iter().map(|view| view.name.as_str()).collect();
        assert_eq!(names, vec!["ann-private", "bob-public"]);
        assert_eq!(views[1].owner_login, "bob@one.test");
        assert!(views.iter().all(|view| view.tenant_id == one));
    }

    given_an_unknown_tenant_when_a_user_is_created_in_it_then_it_fails_and_creates_nothing(store) {
        // GIVEN no tenant 999999
        // WHEN a user is created in it
        let result = store.create_user(999_999, "ghost@nowhere.test", HASH, Level::Viewer);
        // THEN it fails, and the login is still free
        assert!(result.is_err());
        assert!(store.get_user_by_login("ghost@nowhere.test").unwrap().is_none());
    }
}

#[test]
fn given_a_database_an_earlier_release_made_when_it_is_opened_then_it_is_refused_and_left_untouched() {
    // GIVEN a SQLite file with the users and agents tables of 0.12 and no tenants
    let dir = tempfile::tempdir().expect("a temporary directory");
    let path = db_path(dir.path(), "old.db");
    {
        let conn = rusqlite::Connection::open(&path).expect("create the old database");
        conn.execute_batch(
            "CREATE TABLE users (user_id INTEGER PRIMARY KEY, username TEXT, role TEXT);
             CREATE TABLE agents (agent_id TEXT PRIMARY KEY);
             INSERT INTO users(username, role) VALUES('thewatcher', 'global_admin');",
        )
        .expect("write the old tables");
    }
    // WHEN the store opens it
    let error = match SqliteStore::open(&path, &support::initial_admin_password) {
        Ok(_) => panic!("an earlier release's database must be refused"),
        Err(error) => error.to_string(),
    };
    // THEN it is refused with a message that says what to do (ADR-0023)
    assert!(error.contains("before 0.13.0"), "{error}");
    assert!(error.contains("empty database"), "{error}");
    // AND nothing was added to it
    let conn = rusqlite::Connection::open(&path).expect("reopen the old database");
    let tenants: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='tenants'",
            [],
            |row| row.get(0),
        )
        .expect("read the schema");
    assert_eq!(tenants, 0);
    // AND its journal mode is the rollback journal it had: refusing it wrote nothing to the file
    let journal_mode: String = conn
        .query_row("PRAGMA journal_mode", [], |row| row.get(0))
        .expect("read the journal mode");
    assert_eq!(journal_mode, "delete");
}

#[test]
fn given_an_empty_database_file_when_it_is_opened_twice_then_the_second_open_keeps_the_first_bootstrap() {
    // GIVEN a new database file, opened once
    let dir = tempfile::tempdir().expect("a temporary directory");
    let path = db_path(dir.path(), "new.db");
    let first_admin = {
        let store = support::store_backend::sqlite_store(&path);
        store.get_user_by_login(BUILT_IN_ADMIN_LOGIN).unwrap().unwrap()
    };
    // WHEN it is opened again
    let store = support::store_backend::sqlite_store(&path);
    // THEN there is still one tenant and the same built-in admin
    assert_eq!(store.list_tenants().unwrap().len(), 1);
    let admin = store.get_user_by_login(BUILT_IN_ADMIN_LOGIN).unwrap().unwrap();
    assert_eq!(admin.user_id, first_admin.user_id);
    assert_eq!(admin.password_hash, first_admin.password_hash);
}

/// Opens `path` with SQLite directly and returns the names of its tables.
fn table_names(path: &str) -> Vec<String> {
    let conn = rusqlite::Connection::open(path).expect("open the database");
    let mut statement = conn
        .prepare("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
        .expect("prepare");
    statement
        .query_map([], |row| row.get::<_, String>(0))
        .expect("query")
        .map(|name| name.expect("a table name"))
        .collect()
}

#[test]
fn given_a_database_an_earlier_build_of_this_release_made_when_it_is_opened_then_it_is_refused_and_left_untouched() {
    // GIVEN a SQLite file with tenants and settings but no schema version, as
    // the first multi-tenant builds made it
    let dir = tempfile::tempdir().expect("a temporary directory");
    let path = db_path(dir.path(), "phase1.db");
    {
        let conn = rusqlite::Connection::open(&path).expect("create the database");
        conn.execute_batch(
            "CREATE TABLE tenants (tenant_id INTEGER PRIMARY KEY, name TEXT, is_global INTEGER, suspended INTEGER, created_at INTEGER);
             CREATE TABLE server_settings (key TEXT PRIMARY KEY, value TEXT);
             CREATE TABLE users (user_id INTEGER PRIMARY KEY, tenant_id INTEGER, login TEXT);
             INSERT INTO tenants VALUES(1, 'Global', 1, 0, 0);",
        )
        .expect("write the earlier tables");
    }
    let tables_before = table_names(&path);
    // WHEN the store opens it
    let error = match SqliteStore::open(&path, &support::initial_admin_password) {
        Ok(_) => panic!("a database without a schema version must be refused"),
        Err(error) => error.to_string(),
    };
    // THEN it is refused with the message that says what to do
    assert_eq!(error, OLDER_SCHEMA);
    // AND no table was added and no version was written
    assert_eq!(table_names(&path), tables_before);
    let conn = rusqlite::Connection::open(&path).expect("reopen the database");
    let versions: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM server_settings WHERE key=?",
            [SCHEMA_VERSION_SETTING],
            |row| row.get(0),
        )
        .expect("read the settings");
    assert_eq!(versions, 0);
}

#[test]
fn given_a_database_a_newer_release_made_when_it_is_opened_then_it_is_refused_and_left_untouched() {
    // GIVEN a database whose schema version is newer than this build's, in the rollback journal mode
    let dir = tempfile::tempdir().expect("a temporary directory");
    let path = db_path(dir.path(), "newer.db");
    drop(support::store_backend::sqlite_store(&path));
    let newer = (SCHEMA_VERSION + 1).to_string();
    {
        let conn = rusqlite::Connection::open(&path).expect("open the database");
        conn.execute(
            "UPDATE server_settings SET value=? WHERE key=?",
            [newer.as_str(), SCHEMA_VERSION_SETTING],
        )
        .expect("set a newer version");
        let mode: String = conn
            .query_row("PRAGMA journal_mode=DELETE", [], |row| row.get(0))
            .expect("leave the WAL journal mode");
        assert_eq!(mode, "delete");
    }
    // WHEN the store opens it
    let error = match SqliteStore::open(&path, &support::initial_admin_password) {
        Ok(_) => panic!("a newer release's database must be refused"),
        Err(error) => error.to_string(),
    };
    // THEN it is refused, and the newer version is left as it was
    assert_eq!(error, NEWER_SCHEMA);
    let conn = rusqlite::Connection::open(&path).expect("reopen the database");
    let version: String = conn
        .query_row(
            "SELECT value FROM server_settings WHERE key=?",
            [SCHEMA_VERSION_SETTING],
            |row| row.get(0),
        )
        .expect("read the version");
    assert_eq!(version, newer);
    // AND its journal mode is as it was: the refusal came before the pragmas
    let journal_mode: String = conn
        .query_row("PRAGMA journal_mode", [], |row| row.get(0))
        .expect("read the journal mode");
    assert_eq!(journal_mode, "delete");
}
