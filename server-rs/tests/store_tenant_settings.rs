//! Each tenant's own settings (ADR-0018) and the escalation that reads them,
//! against every backend.

mod support;

use support::store_backend::{db_path, store_scenarios};
use thewatcher_server::access::GLOBAL_TENANT_ID;
use thewatcher_server::store::sqlite::SqliteStore;
use thewatcher_server::store::{AgentRecord, AlertRecord, OLDER_SCHEMA, SCHEMA_VERSION_SETTING, Store};

fn new_tenant(store: &dyn Store, name: &str) -> i64 {
    store
        .create_tenant(name, 1)
        .expect("create the tenant")
        .expect("a free tenant name")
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

fn open_alert(store: &dyn Store, agent_id: &str, created_at: i64) -> i64 {
    store
        .insert_alert(&AlertRecord {
            agent_id: agent_id.to_string(),
            indicator: "cpu".to_string(),
            old_status: "green".to_string(),
            new_status: "red".to_string(),
            created_at,
            ..AlertRecord::default()
        })
        .expect("store the alert")
}

fn escalated_at(store: &dyn Store, alert_id: i64) -> i64 {
    store
        .get_alert(alert_id)
        .expect("read the alert")
        .expect("the alert exists")
        .escalated_at
}

store_scenarios! {
    given_two_tenants_when_each_saves_a_setting_then_each_reads_its_own(store) {
        // GIVEN the global tenant and another
        let other = new_tenant(store, "Other");
        // WHEN each saves its own offline timeout, and the other also a webhook
        assert!(store.set_tenant_settings(GLOBAL_TENANT_ID, &[("offline_after_seconds", "120")]).unwrap());
        assert!(store
            .set_tenant_settings(other, &[("offline_after_seconds", "900"), ("notifications.webhook_url", "http://a.test/")])
            .unwrap());
        // THEN each reads its own, and a key a tenant never saved reads as the fallback
        assert_eq!(store.get_tenant_setting(GLOBAL_TENANT_ID, "offline_after_seconds", "").unwrap(), "120");
        assert_eq!(store.get_tenant_setting(other, "offline_after_seconds", "").unwrap(), "900");
        assert_eq!(store.get_tenant_setting(GLOBAL_TENANT_ID, "notifications.webhook_url", "none").unwrap(), "none");
        // AND the server's own settings are apart from them
        assert_eq!(store.get_setting("offline_after_seconds", "unset").unwrap(), "unset");
        // AND listing the key gives each tenant's value by tenant id
        assert_eq!(
            store.list_tenant_setting("offline_after_seconds").unwrap(),
            vec![(GLOBAL_TENANT_ID, "120".to_string()), (other, "900".to_string())]
        );
        assert_eq!(
            store.list_tenant_setting("notifications.webhook_url").unwrap(),
            vec![(other, "http://a.test/".to_string())]
        );
    }

    given_a_saved_setting_when_it_is_saved_again_then_the_new_value_replaces_it(store) {
        // GIVEN a saved escalation timeout
        store.set_tenant_settings(GLOBAL_TENANT_ID, &[("escalation_timeout_seconds", "600")]).unwrap();
        // WHEN it is saved again
        store.set_tenant_settings(GLOBAL_TENANT_ID, &[("escalation_timeout_seconds", "900")]).unwrap();
        // THEN the new value replaces it
        assert_eq!(store.get_tenant_setting(GLOBAL_TENANT_ID, "escalation_timeout_seconds", "").unwrap(), "900");
        assert_eq!(store.list_tenant_setting("escalation_timeout_seconds").unwrap().len(), 1);
    }

    given_an_unknown_tenant_when_settings_are_saved_for_it_then_nothing_is_stored(store) {
        // WHEN settings are saved for a tenant that does not exist
        let saved = store.set_tenant_settings(999_999, &[("offline_after_seconds", "120")]).unwrap();
        // THEN nothing is stored
        assert!(!saved);
        assert!(store.list_tenant_setting("offline_after_seconds").unwrap().is_empty());
    }

    given_a_tenant_with_settings_when_it_is_deleted_then_its_settings_go_with_it(store) {
        // GIVEN a suspended tenant with settings, and the global tenant's
        let doomed = new_tenant(store, "Doomed");
        store.set_tenant_settings(doomed, &[("reports.enabled", "true")]).unwrap();
        store.set_tenant_settings(GLOBAL_TENANT_ID, &[("reports.enabled", "true")]).unwrap();
        assert_eq!(store.set_tenant_suspended(doomed, true).unwrap(), 1);
        // WHEN it is deleted
        assert_eq!(store.delete_tenant(doomed).unwrap(), 1);
        // THEN its settings are gone and the global tenant's stay
        assert_eq!(
            store.list_tenant_setting("reports.enabled").unwrap(),
            vec![(GLOBAL_TENANT_ID, "true".to_string())]
        );
    }

    given_old_alerts_in_two_tenants_when_one_tenant_escalates_then_only_its_alerts_escalate(store) {
        // GIVEN an old open alert in the global tenant and one in another tenant
        let other = new_tenant(store, "Other");
        new_agent(store, GLOBAL_TENANT_ID, "global-agent");
        new_agent(store, other, "other-agent");
        let global_alert = open_alert(store, "global-agent", 1000);
        let other_alert = open_alert(store, "other-agent", 1000);
        // WHEN the other tenant's old alerts are escalated
        store.escalate_old_alerts(other, 5000, 9000).unwrap();
        // THEN its alert is escalated and the global tenant's is not
        assert_eq!(escalated_at(store, other_alert), 9000);
        assert_eq!(escalated_at(store, global_alert), 0);
    }
}

#[test]
fn given_a_database_made_before_tenant_settings_when_it_is_opened_then_it_is_refused_as_an_earlier_build() {
    // GIVEN a database whose schema version is 3, the version before tenant settings
    let dir = tempfile::tempdir().expect("a temporary directory");
    let path = db_path(dir.path(), "part-two.db");
    drop(support::store_backend::sqlite_store(&path));
    rusqlite::Connection::open(&path)
        .expect("open the database")
        .execute(
            "UPDATE server_settings SET value='3' WHERE key=?",
            [SCHEMA_VERSION_SETTING],
        )
        .expect("set version 3");

    // WHEN the store opens it
    let error = match SqliteStore::open(&path, &support::initial_admin_password) {
        Ok(_) => panic!("a version 3 database must be refused"),
        Err(error) => error.to_string(),
    };

    // THEN it is refused as an earlier build's database
    assert_eq!(error, OLDER_SCHEMA);
}
