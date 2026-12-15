//! Each tenant's enrollment token (ADR-0021): one per tenant, made with the
//! tenant, replaced by a regenerate, and found again only by its hash, against
//! every backend.

mod support;

use support::store_backend::{db_path, store_scenarios};
use thewatcher_server::access::GLOBAL_TENANT_ID;
use thewatcher_server::sodium::generic_hash_hex;
use thewatcher_server::store::sqlite::SqliteStore;
use thewatcher_server::store::{
    AgentRecord, EnrollmentTenant, NewTenant, OLDER_SCHEMA, PendingWrite, SCHEMA_VERSION_SETTING, Store,
};

fn new_tenant(store: &dyn Store, name: &str) -> i64 {
    store
        .create_tenant(name, 1)
        .expect("create the tenant")
        .expect("a free tenant name")
}

fn token_of(store: &dyn Store, tenant_id: i64) -> String {
    store
        .get_enrollment_token(tenant_id)
        .expect("read the token")
        .expect("every tenant has a token")
        .token
}

fn add_agent(store: &dyn Store, tenant_id: i64, agent_id: &str, approved: bool, rejected: bool) {
    store
        .upsert_agent(&AgentRecord {
            agent_id: agent_id.to_string(),
            tenant_id,
            approved,
            rejected,
            ..AgentRecord::default()
        })
        .expect("store the agent");
}

fn is_hex_token(token: &str) -> bool {
    token.len() == 48 && token.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

fn pending(agent_id: &str, tenant_id: i64) -> AgentRecord {
    AgentRecord {
        agent_id: agent_id.to_string(),
        tenant_id,
        ..AgentRecord::default()
    }
}

store_scenarios! {
    given_a_tenants_token_when_pending_agents_are_stored_with_it_then_only_its_current_token_of_an_active_tenant_stores_one(store) {
        // GIVEN tenant Acme and its token
        let acme = new_tenant(store, "Acme");
        let token = token_of(store, acme);

        // WHEN a pending agent of Acme is stored with that token
        // THEN it is stored
        assert_eq!(
            store.upsert_pending_agent(&pending("with-current", acme), &token).unwrap(),
            PendingWrite::Stored
        );
        assert!(store.get_agent("with-current").unwrap().is_some());

        // WHEN one is stored with another tenant's token
        // THEN nothing is stored
        let global = token_of(store, GLOBAL_TENANT_ID);
        assert_eq!(
            store.upsert_pending_agent(&pending("with-other", acme), &global).unwrap(),
            PendingWrite::TokenChanged
        );
        assert!(store.get_agent("with-other").unwrap().is_none());

        // WHEN Acme's token is replaced after a request looked the old one up, and its agent is stored with it
        let new = store.replace_enrollment_token(acme, 2).unwrap().expect("Acme exists").token;
        // THEN nothing is stored
        assert_eq!(
            store.upsert_pending_agent(&pending("with-old", acme), &token).unwrap(),
            PendingWrite::TokenChanged
        );
        assert!(store.get_agent("with-old").unwrap().is_none());

        // WHEN Acme is suspended and an agent is stored with its current token
        assert_eq!(store.set_tenant_suspended(acme, true).unwrap(), 1);
        // THEN nothing is stored
        assert_eq!(
            store.upsert_pending_agent(&pending("while-suspended", acme), &new).unwrap(),
            PendingWrite::TokenChanged
        );
        assert!(store.get_agent("while-suspended").unwrap().is_none());
    }

    given_stored_agents_when_a_pending_write_meets_them_then_only_a_pending_record_of_its_tenant_with_its_key_is_updated(store) {
        // GIVEN tenant Acme with a pending agent holding key K, a pending agent with no key yet, an approved and a
        // rejected agent, and a pending agent of the global tenant
        let acme = new_tenant(store, "Acme");
        let token = token_of(store, acme);
        let keyed = |agent_id: &str, tenant_id: i64, key: &str, hostname: &str| AgentRecord {
            curve_public_key_z85: key.to_string(),
            hostname: hostname.to_string(),
            last_seen: 7,
            ..pending(agent_id, tenant_id)
        };
        store.upsert_agent(&keyed("pending", acme, "K", "old")).unwrap();
        store.upsert_agent(&keyed("keyless", acme, "", "old")).unwrap();
        add_agent(store, acme, "approved", true, false);
        add_agent(store, acme, "rejected", false, true);
        store.upsert_agent(&keyed("global-pending", GLOBAL_TENANT_ID, "K", "old")).unwrap();

        // WHEN Acme's pending agent asks again with its key
        // THEN its record is updated
        assert_eq!(
            store.upsert_pending_agent(&keyed("pending", acme, "K", "new"), &token).unwrap(),
            PendingWrite::Stored
        );
        assert_eq!(store.get_agent("pending").unwrap().unwrap().hostname, "new");

        // WHEN the keyless pending agent asks with a key
        // THEN its record takes the key
        assert_eq!(
            store.upsert_pending_agent(&keyed("keyless", acme, "K2", "new"), &token).unwrap(),
            PendingWrite::Stored
        );
        assert_eq!(store.get_agent("keyless").unwrap().unwrap().curve_public_key_z85, "K2");

        // WHEN a write meets a pending record holding another key, an approved record, a rejected record, or
        // another tenant's record
        // THEN nothing is written, and each record is as it was (SEC-06, ADR-0021)
        for agent_id in ["pending", "approved", "rejected", "global-pending"] {
            let before = store.get_agent(agent_id).unwrap().unwrap();
            assert_eq!(
                store.upsert_pending_agent(&keyed(agent_id, acme, "OTHER", "attacker"), &token).unwrap(),
                PendingWrite::RecordChanged,
                "{agent_id}"
            );
            let after = store.get_agent(agent_id).unwrap().unwrap();
            assert_eq!(after.tenant_id, before.tenant_id, "{agent_id}");
            assert_eq!(after.curve_public_key_z85, before.curve_public_key_z85, "{agent_id}");
            assert_eq!(after.hostname, before.hostname, "{agent_id}");
            assert_eq!(after.last_seen, before.last_seen, "{agent_id}");
        }
    }

    given_a_new_database_when_the_global_tenants_token_is_read_then_it_is_a_48_character_hex_token_that_finds_the_global_tenant(store) {
        // GIVEN a new database
        // WHEN the global tenant's token is read
        let token = token_of(store, GLOBAL_TENANT_ID);

        // THEN it is 48 lower-case hex characters, made with the database, and it finds the global tenant
        assert!(is_hex_token(&token), "{token}");
        assert_eq!(
            store.find_enrollment_tenant(&token).expect("look the token up"),
            Some(EnrollmentTenant { tenant_id: GLOBAL_TENANT_ID, suspended: false })
        );
    }

    given_tenants_made_both_ways_when_their_tokens_are_read_then_each_has_its_own_and_each_finds_its_tenant(store) {
        // GIVEN a tenant made on its own and one made with its first admin
        let plain = new_tenant(store, "Plain");
        let NewTenant::Created { tenant_id: with_admin, .. } = store
            .create_tenant_with_admin("Staffed", "boss@staffed.test", "not-a-real-hash", 5)
            .expect("create the tenant")
        else {
            panic!("a free name and login");
        };

        // WHEN their tokens are read
        let tokens = [token_of(store, GLOBAL_TENANT_ID), token_of(store, plain), token_of(store, with_admin)];

        // THEN each tenant has its own token, and each token finds its own tenant
        assert_ne!(tokens[0], tokens[1]);
        assert_ne!(tokens[0], tokens[2]);
        assert_ne!(tokens[1], tokens[2]);
        for (token, tenant_id) in tokens.iter().zip([GLOBAL_TENANT_ID, plain, with_admin]) {
            assert!(is_hex_token(token), "{token}");
            assert_eq!(
                store.find_enrollment_tenant(token).expect("look the token up").map(|found| found.tenant_id),
                Some(tenant_id)
            );
        }
        // AND a new tenant's token is dated with the tenant
        assert_eq!(store.get_enrollment_token(with_admin).unwrap().unwrap().created_at, 5);
    }

    given_a_tenants_token_when_it_is_replaced_then_the_new_token_finds_the_tenant_and_the_old_one_finds_nothing(store) {
        // GIVEN a tenant and its token
        let tenant = new_tenant(store, "Acme");
        let old = token_of(store, tenant);

        // WHEN its token is replaced
        let replaced = store
            .replace_enrollment_token(tenant, 42)
            .expect("replace the token")
            .expect("the tenant exists");

        // THEN the new token is another 48-character token, read back as the tenant's, dated now
        assert!(is_hex_token(&replaced.token));
        assert_ne!(replaced.token, old);
        assert_eq!(store.get_enrollment_token(tenant).unwrap(), Some(replaced.clone()));
        assert_eq!(replaced.created_at, 42);
        // AND only the new token finds the tenant
        assert_eq!(
            store.find_enrollment_tenant(&replaced.token).unwrap().map(|found| found.tenant_id),
            Some(tenant)
        );
        assert_eq!(store.find_enrollment_tenant(&old).unwrap(), None);
        // AND the other tenants' tokens are unchanged
        let global = token_of(store, GLOBAL_TENANT_ID);
        assert_eq!(
            store.find_enrollment_tenant(&global).unwrap().map(|found| found.tenant_id),
            Some(GLOBAL_TENANT_ID)
        );
    }

    given_an_unknown_tenant_when_its_token_is_read_or_replaced_then_there_is_none(store) {
        // GIVEN a tenant id that does not exist
        // WHEN its token is read or replaced
        // THEN there is none, and nothing is made
        assert_eq!(store.get_enrollment_token(999_999).unwrap(), None);
        assert_eq!(store.replace_enrollment_token(999_999, 1).unwrap(), None);
    }

    given_a_suspended_tenant_when_its_token_is_looked_up_then_the_tenant_is_found_and_marked_suspended(store) {
        // GIVEN a suspended tenant
        let tenant = new_tenant(store, "Paused");
        assert_eq!(store.set_tenant_suspended(tenant, true).unwrap(), 1);

        // WHEN its token is looked up
        let found = store.find_enrollment_tenant(&token_of(store, tenant)).unwrap();

        // THEN the tenant is found, and marked suspended so enrollment can refuse it
        assert_eq!(found, Some(EnrollmentTenant { tenant_id: tenant, suspended: true }));
    }

    given_tokens_no_tenant_holds_when_they_are_looked_up_then_no_tenant_is_found(store) {
        // GIVEN tokens no tenant holds: empty, made up, and a real one's hash rather than the token
        let real = token_of(store, GLOBAL_TENANT_ID);
        let its_hash = generic_hash_hex(real.as_bytes()).expect("hash the token");
        // WHEN they are looked up
        // THEN none finds a tenant
        for token in ["", "not-a-token", its_hash.as_str(), &real.to_uppercase()] {
            assert_eq!(store.find_enrollment_tenant(token).unwrap(), None, "{token}");
        }
    }

    given_agents_in_two_tenants_when_a_tenants_pending_agents_are_counted_then_only_its_pending_ones_count(store) {
        // GIVEN tenant A with two pending, one approved and one rejected agent, and tenant B with one pending
        let a = new_tenant(store, "A");
        let b = new_tenant(store, "B");
        add_agent(store, a, "a-pending-1", false, false);
        add_agent(store, a, "a-pending-2", false, false);
        add_agent(store, a, "a-approved", true, false);
        add_agent(store, a, "a-rejected", false, true);
        add_agent(store, b, "b-pending", false, false);

        // WHEN each tenant's pending agents are counted
        // THEN each count holds only that tenant's pending agents
        assert_eq!(store.count_pending_agents(a).unwrap(), 2);
        assert_eq!(store.count_pending_agents(b).unwrap(), 1);
        assert_eq!(store.count_pending_agents(GLOBAL_TENANT_ID).unwrap(), 0);
    }
}

#[test]
fn given_a_new_sqlite_database_when_its_tenants_row_is_read_then_it_keeps_the_token_with_its_generic_hash() {
    // GIVEN a new SQLite database
    let dir = tempfile::tempdir().expect("a temporary directory");
    let path = db_path(dir.path(), "tokens.db");
    drop(support::store_backend::sqlite_store(&path));

    // WHEN the global tenant's row is read directly
    let conn = rusqlite::Connection::open(&path).expect("open the database");
    let (token, hash): (String, String) = conn
        .query_row(
            "SELECT enrollment_token, enrollment_token_hash FROM tenants WHERE tenant_id=?",
            [GLOBAL_TENANT_ID],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("read the global tenant");

    // THEN the stored hash is libsodium's generic hash of the token, the form lookups use
    assert_eq!(hash, generic_hash_hex(token.as_bytes()).expect("hash the token"));
}

#[test]
fn given_a_database_made_by_part_one_of_this_release_when_it_is_opened_then_it_is_refused_as_an_earlier_build() {
    // GIVEN a database whose schema version is 2, the version before enrollment tokens moved into it
    let dir = tempfile::tempdir().expect("a temporary directory");
    let path = db_path(dir.path(), "part-one.db");
    drop(support::store_backend::sqlite_store(&path));
    rusqlite::Connection::open(&path)
        .expect("open the database")
        .execute(
            "UPDATE server_settings SET value='2' WHERE key=?",
            [SCHEMA_VERSION_SETTING],
        )
        .expect("set version 2");

    // WHEN the store opens it
    let error = match SqliteStore::open(&path, &support::initial_admin_password) {
        Ok(_) => panic!("a version 2 database must be refused"),
        Err(error) => error.to_string(),
    };

    // THEN it is refused as an earlier build's database
    assert_eq!(error, OLDER_SCHEMA);
}
