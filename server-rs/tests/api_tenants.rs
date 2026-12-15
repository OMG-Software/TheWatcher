//! Tenants through the API (ADR-0018): global admins create a tenant with its
//! first admin, rename, suspend, resume and delete it, and read every agent and
//! user on the server for Control Panel. Everyone signed in reads the tenants
//! they may view.

mod support;

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use support::api::{ApiFixture, ApiReply, GLOBAL_TENANT_ID, Level};
use support::captured_log::CapturedLog;
use support::faulty_sqlite::FaultySqlite;
use thewatcher::commands::CommandType;
use thewatcher::crypto::generate_curve_keypair;
use thewatcher_server::server::bind_approved_agent_keys;
use thewatcher_server::store::AgentRecord;
use thewatcher_server::zap::ZapHandler;

/// The global tenant with an admin, an operator and a viewer; tenant "Other"
/// with an admin, a viewer and an approved agent.
struct World {
    fx: ApiFixture,
    other: i64,
}

fn world() -> World {
    let fx = ApiFixture::new();
    let other = fx.add_tenant("Other");
    fx.add_user("g-admin", Level::Admin);
    fx.add_user("g-operator", Level::Operator);
    fx.add_user("g-viewer", Level::Viewer);
    fx.add_user_in(other, "o-admin", Level::Admin);
    fx.add_user_in(other, "o-viewer", Level::Viewer);
    fx.add_agent_in(other, "other-agent", true);
    World { fx, other }
}

fn create_body(name: &str, admin_login: &str) -> Value {
    json!({ "name": name, "admin_login": admin_login })
}

fn names(reply: &ApiReply) -> Vec<String> {
    reply
        .body
        .as_array()
        .expect("a list of tenants")
        .iter()
        .map(|tenant| tenant["name"].as_str().expect("a name").to_string())
        .collect()
}

fn tenant_json(reply: &ApiReply, name: &str) -> Value {
    reply
        .body
        .as_array()
        .expect("a list of tenants")
        .iter()
        .find(|tenant| tenant["name"] == name)
        .unwrap_or_else(|| panic!("tenant {name} is listed"))
        .clone()
}

/// Stores a key-bearing agent of `tenant_id`, approved or pending, and binds
/// the key in ZAP when approved, as the server does at startup.
fn keyed_agent(fx: &ApiFixture, tenant_id: i64, agent_id: &str, approved: bool) -> String {
    let key = generate_curve_keypair().expect("a key pair").public_key_z85;
    fx.store
        .upsert_agent(&AgentRecord {
            agent_id: agent_id.to_string(),
            tenant_id,
            hostname: format!("{agent_id}-host"),
            curve_public_key_z85: key.clone(),
            approved,
            ..AgentRecord::default()
        })
        .expect("store the agent");
    if approved {
        fx.zap.add_key(&key, agent_id);
    }
    key
}

// ── Reading tenants ─────────────────────────────────────────────────────────

#[test]
fn given_tenants_when_a_global_user_lists_them_then_every_tenant_is_there_with_its_counts() {
    // GIVEN the global tenant and another with two users and an agent
    let w = world();
    // WHEN a global viewer lists the tenants
    let reply = w.fx.request("GET", "/api/tenants", "g-viewer", None);
    // THEN both are listed, the global one first, with their counts
    assert_eq!(reply.status, 200);
    assert_eq!(names(&reply), vec!["Global", "Other"]);
    let other = tenant_json(&reply, "Other");
    assert_eq!(other["tenant_id"], w.other);
    assert_eq!(other["global"], false);
    assert_eq!(other["suspended"], false);
    assert_eq!(other["agent_count"], 1);
    assert_eq!(other["user_count"], 2);
    assert_eq!(tenant_json(&reply, "Global")["global"], true);
}

#[test]
fn given_tenants_when_a_user_of_another_tenant_lists_them_then_only_its_own_is_there() {
    // GIVEN the global tenant and another
    let w = world();
    // WHEN the other tenant's admin lists tenants, and someone with no session tries
    let own = w.fx.request("GET", "/api/tenants", "o-admin", None);
    let anonymous = w.fx.request("GET", "/api/tenants", "", None);
    // THEN the admin sees its own tenant only, and no session is 401
    assert_eq!(own.status, 200);
    assert_eq!(names(&own), vec!["Other"]);
    assert_eq!(anonymous.status, 401);
}

// ── Creating a tenant ───────────────────────────────────────────────────────

#[test]
fn given_a_global_admin_when_it_creates_a_tenant_then_the_first_admin_must_change_the_generated_password() {
    // GIVEN a captured log and a global admin
    let log = CapturedLog::new();
    let w = world();
    // WHEN it creates tenant Acme with its first admin
    let reply = w.fx.request(
        "POST",
        "/api/tenants",
        "g-admin",
        Some(&create_body("Acme", "Boss@Acme.test")),
    );
    // THEN the tenant exists, and the answer holds the generated password once
    assert_eq!(reply.status, 201, "{:?}", reply.body);
    let tenant_id = reply.body["tenant_id"].as_i64().expect("tenant_id");
    let password = reply.body["admin_password"]
        .as_str()
        .expect("admin_password")
        .to_string();
    assert!(
        password.len() >= 16,
        "a generated password, {} characters long",
        password.len()
    );
    assert_eq!(w.fx.store.get_tenant(tenant_id).unwrap().expect("created").name, "Acme");
    let admin =
        w.fx.store
            .get_user_by_login("boss@acme.test")
            .unwrap()
            .expect("the admin");
    assert_eq!(admin.tenant_id, tenant_id);
    assert_eq!(admin.level, Level::Admin);
    assert_eq!(reply.body["admin_user_id"], admin.user_id);
    // AND signing in with it asks for a new password, and opens no session
    let first =
        w.fx.client
            .post_json(
                "/api/login",
                &[],
                &json!({ "login": "boss@acme.test", "password": password }).to_string(),
            )
            .expect("an answer");
    assert_eq!(first.status, 403);
    assert_eq!(first.json()["password_change_required"], true);
    // AND signing in with a new password opens a session in the new tenant
    let second =
        w.fx.client
            .post_json(
                "/api/login",
                &[],
                &json!({ "login": "boss@acme.test", "password": password, "new_password": "a-password-of-my-own" })
                    .to_string(),
            )
            .expect("an answer");
    assert_eq!(second.status, 200, "{}", second.text());
    assert_eq!(second.json()["tenant_id"], tenant_id);
    assert_eq!(second.json()["global"], false);
    assert_eq!(second.json()["level"], "admin");
    assert!(
        !w.fx
            .store
            .get_user(admin.user_id)
            .unwrap()
            .unwrap()
            .password_change_required
    );
    // AND the creation is audited, without the password
    log.settle();
    let text = log.read();
    assert!(
        text.contains("AUDIT event=tenant_create outcome=success user=\"g-admin\""),
        "{text}"
    );
    assert!(text.contains("target=\"Acme\""), "{text}");
    assert!(!text.contains(&password), "the generated password is never logged");
}

#[test]
fn given_callers_other_than_a_global_admin_at_home_when_they_create_a_tenant_then_it_is_refused_and_nothing_is_created()
{
    // GIVEN a tenant admin, a global operator, a global admin viewing another tenant, and no session
    let w = world();
    let body = create_body("Acme", "boss@acme.test");
    // WHEN each tries to create a tenant
    let tenant_admin = w.fx.request("POST", "/api/tenants", "o-admin", Some(&body));
    let operator = w.fx.request("POST", "/api/tenants", "g-operator", Some(&body));
    let viewing = w.fx.request_in(w.other, "POST", "/api/tenants", "g-admin", Some(&body));
    let anonymous = w.fx.request("POST", "/api/tenants", "", Some(&body));
    // THEN each is refused, and there are still two tenants
    assert_eq!(tenant_admin.status, 403);
    assert_eq!(operator.status, 403);
    assert_eq!(viewing.status, 403);
    assert_eq!(anonymous.status, 401);
    assert_eq!(w.fx.store.list_tenants().unwrap().len(), 2);
    assert!(w.fx.store.get_user_by_login("boss@acme.test").unwrap().is_none());
}

#[test]
fn given_bad_tenant_names_and_logins_when_a_tenant_is_created_then_each_is_400() {
    // GIVEN a global admin
    let w = world();
    let long = "x".repeat(65);
    for name in [
        "",
        "   ",
        " Acme",
        "Acme ",
        long.as_str(),
        "Ac\u{0}me",
        "Ac\nme",
        "Ac\tme",
    ] {
        // WHEN the name is empty, padded, too long or holds a control character
        let reply = w.fx.request(
            "POST",
            "/api/tenants",
            "g-admin",
            Some(&create_body(name, "boss@acme.test")),
        );
        // THEN it is refused as invalid
        assert_eq!(reply.status, 400, "name {name:?}");
    }
    for body in [
        create_body("Acme", "not-an-email"),
        json!({ "name": "Acme" }),
        json!({ "admin_login": "boss@acme.test" }),
        json!({ "name": 5, "admin_login": "boss@acme.test" }),
    ] {
        // WHEN the admin's login is not an address, or a field is missing or of the wrong type
        let reply = w.fx.request("POST", "/api/tenants", "g-admin", Some(&body));
        // THEN it is refused as invalid
        assert_eq!(reply.status, 400, "body {body}");
    }
    // AND nothing was created
    assert_eq!(w.fx.store.list_tenants().unwrap().len(), 2);
}

#[test]
fn given_a_taken_name_or_login_when_a_tenant_is_created_then_it_is_409_and_nothing_is_created() {
    // GIVEN tenant Other and a user with an address login
    let w = world();
    w.fx.add_user_in(w.other, "taken@x.test", Level::Viewer);
    // WHEN a tenant is created with Other's name, and with the taken login in other capitals
    let name = w.fx.request(
        "POST",
        "/api/tenants",
        "g-admin",
        Some(&create_body("Other", "boss@acme.test")),
    );
    let login = w.fx.request(
        "POST",
        "/api/tenants",
        "g-admin",
        Some(&create_body("Acme", "TAKEN@x.test")),
    );
    // THEN both are conflicts, and nothing was created
    assert_eq!(name.status, 409);
    assert_eq!(login.status, 409);
    assert_eq!(w.fx.store.list_tenants().unwrap().len(), 2);
    assert!(w.fx.store.get_user_by_login("boss@acme.test").unwrap().is_none());
}

// ── Renaming ────────────────────────────────────────────────────────────────

#[test]
fn given_a_global_admin_when_it_renames_tenants_then_only_a_free_valid_name_is_taken() {
    // GIVEN the global tenant and another
    let w = world();
    let path = format!("/api/tenants/{}", w.other);
    // WHEN it renames Other to a free name, to the global tenant's name, to a bad name, and an unknown tenant
    let free =
        w.fx.request("PUT", &path, "g-admin", Some(&json!({ "name": "Renamed" })));
    let taken =
        w.fx.request("PUT", &path, "g-admin", Some(&json!({ "name": "Global" })));
    let bad =
        w.fx.request("PUT", &path, "g-admin", Some(&json!({ "name": " padded" })));
    let unknown = w.fx.request(
        "PUT",
        "/api/tenants/999999",
        "g-admin",
        Some(&json!({ "name": "Ghost" })),
    );
    // THEN only the free name is taken
    assert_eq!(free.status, 200);
    assert_eq!(taken.status, 409);
    assert_eq!(bad.status, 400);
    assert_eq!(unknown.status, 404);
    assert_eq!(w.fx.store.get_tenant(w.other).unwrap().unwrap().name, "Renamed");
}

#[test]
fn given_a_tenant_admin_when_it_renames_its_own_tenant_then_it_is_refused() {
    // GIVEN the other tenant's admin
    let w = world();
    // WHEN it renames its own tenant
    let reply = w.fx.request(
        "PUT",
        &format!("/api/tenants/{}", w.other),
        "o-admin",
        Some(&json!({ "name": "Mine" })),
    );
    // THEN only global admins rename tenants
    assert_eq!(reply.status, 403);
    assert_eq!(w.fx.store.get_tenant(w.other).unwrap().unwrap().name, "Other");
}

// ── Suspending and resuming ─────────────────────────────────────────────────

#[test]
fn given_a_tenant_with_signed_in_users_and_connected_agents_when_it_is_suspended_then_both_are_cut_off_until_it_is_resumed()
 {
    // GIVEN a tenant whose admin is signed in and whose agent's key is bound in ZAP, with a session open under it
    let w = world();
    let key = keyed_agent(&w.fx, w.other, "keyed-agent", true);
    let session_generation = w.fx.zap.generation_for_key(&key);
    assert!(session_generation.is_some());
    assert_eq!(w.fx.request("GET", "/api/session", "o-admin", None).status, 200);
    // WHEN a global admin suspends it
    let suspended =
        w.fx.request("POST", &format!("/api/tenants/{}/suspend", w.other), "g-admin", None);
    // THEN its users' sessions end, it reads as suspended, and its agent's key is no longer accepted
    assert_eq!(suspended.status, 200);
    assert_eq!(w.fx.request("GET", "/api/session", "o-admin", None).status, 401);
    let listed = w.fx.request("GET", "/api/tenants", "g-viewer", None);
    assert_eq!(tenant_json(&listed, "Other")["suspended"], true);
    assert_eq!(w.fx.zap.user_id_for_key(&key), None);
    assert_eq!(w.fx.zap.generation_for_key(&key), None);
    // WHEN it is resumed
    let resumed =
        w.fx.request("POST", &format!("/api/tenants/{}/resume", w.other), "g-admin", None);
    // THEN its agent's key is accepted again, and the session opened before the suspension is current again
    assert_eq!(resumed.status, 200);
    assert!(!w.fx.store.get_tenant(w.other).unwrap().unwrap().suspended);
    assert_eq!(w.fx.zap.user_id_for_key(&key), Some("keyed-agent".to_string()));
    assert_eq!(w.fx.zap.generation_for_key(&key), session_generation);
}

#[test]
fn given_a_suspended_tenant_whose_agent_still_counts_as_connected_when_a_global_operator_sends_it_commands_then_none_is_queued()
 {
    // GIVEN a suspended tenant whose approved agent the server still counts as connected (it has not seen the
    // agent since)
    let w = world();
    let agent = "/api/agents/other-agent";
    let suspend = format!("/api/tenants/{}/suspend", w.other);
    assert_eq!(w.fx.request("POST", &suspend, "g-admin", None).status, 200);
    // WHEN a global operator acting in the tenant asks the agent for its status and puts it in maintenance
    let command =
        w.fx.request_in(w.other, "POST", &format!("{agent}/get_status"), "g-operator", None);
    let maintenance = w.fx.request_in(
        w.other,
        "POST",
        &format!("{agent}/maintenance"),
        "g-operator",
        Some(&json!({ "reason": "patching" })),
    );
    // THEN the command is refused, maintenance is recorded, and nothing is queued for the agent
    assert_eq!(command.status, 409, "{}", command.body);
    assert_eq!(maintenance.status, 200, "{}", maintenance.body);
    assert!(w.fx.api.drain_commands().is_empty());
    // WHEN the tenant is resumed and the operator asks again
    let resume = format!("/api/tenants/{}/resume", w.other);
    assert_eq!(w.fx.request("POST", &resume, "g-admin", None).status, 200);
    let again =
        w.fx.request_in(w.other, "POST", &format!("{agent}/get_status"), "g-operator", None);
    // THEN the command is queued
    assert_eq!(again.status, 200, "{}", again.body);
    assert_eq!(w.fx.api.drain_commands().len(), 1);
}

#[test]
fn given_a_suspended_tenant_with_a_connected_agent_and_one_that_dropped_when_it_is_resumed_then_the_connected_one_gets_a_full_timeout()
 {
    // GIVEN a suspended tenant: its agent still counts as connected but its last frame is as old as the
    // suspension, and a second agent had dropped before
    let w = world();
    w.fx.add_agent_in(w.other, "dropped-agent", true);
    w.fx.store.touch_agent("other-agent", 1000, true, "").unwrap();
    w.fx.store.touch_agent("dropped-agent", 1000, false, "").unwrap();
    let suspend = format!("/api/tenants/{}/suspend", w.other);
    assert_eq!(w.fx.request("POST", &suspend, "g-admin", None).status, 200);
    let before = now_ms();

    // WHEN a global admin resumes it
    let resume = format!("/api/tenants/{}/resume", w.other);
    assert_eq!(w.fx.request("POST", &resume, "g-admin", None).status, 200);

    // THEN the connected agent's offline timeout starts again from the resume, so the sweep does not page about
    // it at once; the one that had dropped is left as it was
    let agent = |id: &str| w.fx.store.get_agent(id).unwrap().expect("the agent");
    assert!(agent("other-agent").last_seen >= before);
    assert!(agent("other-agent").connected);
    assert_eq!(agent("dropped-agent").last_seen, 1000);
    assert!(!agent("dropped-agent").connected);
}

#[test]
fn given_connected_agents_when_a_resume_is_refused_or_finds_the_tenant_active_then_no_agent_is_touched() {
    // GIVEN a connected agent of the global tenant and one of an active tenant, both last seen long ago
    let w = world();
    w.fx.add_agent_in(GLOBAL_TENANT_ID, "global-agent", true);
    w.fx.store.touch_agent("global-agent", 1000, true, "").unwrap();
    w.fx.store.touch_agent("other-agent", 1000, true, "").unwrap();

    // WHEN a global admin resumes the global tenant, a tenant that does not exist, and the active tenant
    let resume = |tenant_id: i64| {
        w.fx.request("POST", &format!("/api/tenants/{tenant_id}/resume"), "g-admin", None)
            .status
    };
    let refused_global = resume(GLOBAL_TENANT_ID);
    let refused_missing = resume(9999);
    let active = resume(w.other);

    // THEN the first two are refused, the third changes nothing, and neither agent's timeout restarts
    assert_eq!(refused_global, 409);
    assert_eq!(refused_missing, 404);
    assert_eq!(active, 200);
    let last_seen = |id: &str| w.fx.store.get_agent(id).unwrap().expect("the agent").last_seen;
    assert_eq!(last_seen("global-agent"), 1000);
    assert_eq!(last_seen("other-agent"), 1000);
}

#[test]
fn given_commands_queued_for_agents_of_two_tenants_when_one_tenant_is_suspended_then_only_its_commands_are_dropped() {
    // GIVEN a command queued, and not yet sent, for an agent of tenant Other and one for an agent of the global tenant
    let w = world();
    w.fx.add_agent_in(GLOBAL_TENANT_ID, "global-agent", true);
    let api = w.fx.api.api();
    api.enqueue_simple_command("other-agent", CommandType::GetStatus)
        .unwrap();
    api.enqueue_simple_command("global-agent", CommandType::GetStatus)
        .unwrap();

    // WHEN tenant Other is suspended
    let suspend = format!("/api/tenants/{}/suspend", w.other);
    assert_eq!(w.fx.request("POST", &suspend, "g-admin", None).status, 200);

    // THEN its agent's command is gone, so a resume soon after cannot send it, and the other one is still queued
    let queued: Vec<String> =
        w.fx.api
            .drain_commands()
            .into_iter()
            .map(|pending| pending.agent_id)
            .collect();
    assert_eq!(queued, vec!["global-agent".to_string()]);
}

#[test]
fn given_commands_the_loop_has_taken_from_the_queue_when_their_tenant_is_suspended_and_resumed_before_they_are_sent_then_they_count_as_cut_off()
 {
    // GIVEN commands for an agent of tenant Other and for a global agent, taken from the queue by the server loop
    // and not sent yet
    let w = world();
    w.fx.add_agent_in(GLOBAL_TENANT_ID, "global-agent", true);
    let api = w.fx.api.api();
    api.enqueue_simple_command("other-agent", CommandType::GetStatus)
        .unwrap();
    api.enqueue_simple_command("global-agent", CommandType::GetStatus)
        .unwrap();
    let taken = w.fx.api.drain_commands();

    // WHEN tenant Other is suspended and resumed before the loop sends them, and a command is queued after
    let suspend = format!("/api/tenants/{}/suspend", w.other);
    let resume = format!("/api/tenants/{}/resume", w.other);
    assert_eq!(w.fx.request("POST", &suspend, "g-admin", None).status, 200);
    assert_eq!(w.fx.request("POST", &resume, "g-admin", None).status, 200);
    api.enqueue_simple_command("other-agent", CommandType::GetStatus)
        .unwrap();
    let after = w.fx.api.drain_commands();

    // THEN the one for Other's agent was suspended since it was queued, so the dispatcher drops it though the
    // tenant is active again; the global agent's and the one queued after the resume are not
    let since = |command: &thewatcher_server::api::PendingCommand, tenant: i64| {
        api.suspended_since(tenant, command.queued_after_suspensions)
    };
    assert!(since(&taken[0], w.other));
    assert!(!since(&taken[1], GLOBAL_TENANT_ID));
    assert!(!since(&after[0], w.other));
}

#[test]
fn given_agents_that_cannot_be_read_when_a_tenant_is_suspended_then_it_fails_before_anything_changes() {
    // GIVEN a tenant with an approved agent, on a store whose agents can no longer be read
    let faulty = FaultySqlite::new();
    let fx = ApiFixture::with_store(Arc::clone(&faulty.store), |_| {});
    let other = fx.add_tenant("Other");
    fx.add_user("g-admin", Level::Admin);
    let key = keyed_agent(&fx, other, "keyed-agent", true);
    faulty
        .raw()
        .execute_batch("ALTER TABLE agents RENAME TO agents_out_of_reach;")
        .expect("put the agents out of reach");
    // WHEN a global admin suspends it
    let reply = fx.request("POST", &format!("/api/tenants/{other}/suspend"), "g-admin", None);
    // THEN it fails, and nothing changed: the tenant is active and its agent's key still accepted
    assert_eq!(reply.status, 500);
    faulty
        .raw()
        .execute_batch("ALTER TABLE agents_out_of_reach RENAME TO agents;")
        .expect("put the agents back");
    assert!(!fx.store.get_tenant(other).unwrap().unwrap().suspended);
    assert_eq!(fx.zap.user_id_for_key(&key), Some("keyed-agent".to_string()));
}

#[test]
fn given_a_suspended_tenant_when_its_first_admin_signs_in_with_a_new_password_then_nothing_changes() {
    // GIVEN tenant Acme, created with a first admin, then suspended
    let w = world();
    let created = w.fx.request(
        "POST",
        "/api/tenants",
        "g-admin",
        Some(&create_body("Acme", "boss@acme.test")),
    );
    assert_eq!(created.status, 201, "{:?}", created.body);
    let tenant_id = created.body["tenant_id"].as_i64().expect("tenant_id");
    let password = created.body["admin_password"]
        .as_str()
        .expect("admin_password")
        .to_string();
    let admin =
        w.fx.store
            .get_user_by_login("boss@acme.test")
            .unwrap()
            .expect("the admin");
    let suspended =
        w.fx.request("POST", &format!("/api/tenants/{tenant_id}/suspend"), "g-admin", None);
    assert_eq!(suspended.status, 200);
    // WHEN the admin signs in with the generated password and a new one
    let body =
        json!({ "login": "boss@acme.test", "password": password, "new_password": "a-password-of-my-own" }).to_string();
    let reply = w.fx.client.post_json("/api/login", &[], &body).expect("an answer");
    // THEN it is refused, and its password and the need to change it are as they were
    assert_eq!(reply.status, 401, "{}", reply.text());
    let after = w.fx.store.get_user(admin.user_id).unwrap().expect("the admin");
    assert_eq!(after.password_hash, admin.password_hash);
    assert!(after.password_change_required);
    // WHEN the tenant is resumed and the admin signs in the same way
    let resumed =
        w.fx.request("POST", &format!("/api/tenants/{tenant_id}/resume"), "g-admin", None);
    assert_eq!(resumed.status, 200);
    let again = w.fx.client.post_json("/api/login", &[], &body).expect("an answer");
    // THEN the new password is set and a session starts
    assert_eq!(again.status, 200, "{}", again.text());
}

#[test]
fn given_the_global_tenant_or_an_unknown_one_when_it_is_suspended_then_it_is_refused() {
    // GIVEN a global admin
    let w = world();
    // WHEN it suspends the global tenant and an unknown one, and a tenant admin suspends its own
    let global = w.fx.request(
        "POST",
        &format!("/api/tenants/{GLOBAL_TENANT_ID}/suspend"),
        "g-admin",
        None,
    );
    let unknown = w.fx.request("POST", "/api/tenants/999999/suspend", "g-admin", None);
    let own =
        w.fx.request("POST", &format!("/api/tenants/{}/suspend", w.other), "o-admin", None);
    // THEN each is refused and nothing is suspended
    assert_eq!(global.status, 409);
    assert_eq!(unknown.status, 404);
    assert_eq!(own.status, 403);
    assert!(
        w.fx.store
            .list_tenants()
            .unwrap()
            .iter()
            .all(|tenant| !tenant.suspended)
    );
}

#[test]
fn given_a_suspended_tenant_when_one_of_its_pending_agents_is_approved_then_it_is_refused_and_its_key_stays_out() {
    // GIVEN a suspended tenant with a pending agent
    let w = world();
    let key = keyed_agent(&w.fx, w.other, "pending-agent", false);
    assert_eq!(w.fx.store.set_tenant_suspended(w.other, true).unwrap(), 1);
    // WHEN a global admin viewing that tenant approves it
    let reply =
        w.fx.request_in(w.other, "POST", "/api/agents/pending-agent/approve", "g-admin", None);
    // THEN the approval is refused, the agent stays pending and its key is not accepted
    assert_eq!(reply.status, 409);
    assert!(!w.fx.store.get_agent("pending-agent").unwrap().unwrap().approved);
    assert_eq!(w.fx.zap.user_id_for_key(&key), None);
}

#[test]
fn given_a_suspended_tenant_when_a_restarted_server_binds_the_approved_keys_then_its_agents_stay_out() {
    // GIVEN approved agents with keys in the global tenant and in a suspended tenant
    let w = world();
    let active_key = keyed_agent(&w.fx, GLOBAL_TENANT_ID, "active-agent", true);
    let suspended_key = keyed_agent(&w.fx, w.other, "suspended-agent", true);
    assert_eq!(w.fx.store.set_tenant_suspended(w.other, true).unwrap(), 1);
    // WHEN a server starting on this database binds the approved agents' keys
    let ctx = zmq::Context::new();
    let zap = ZapHandler::new(&ctx).expect("bind the ZAP endpoint");
    let bound = bind_approved_agent_keys(&*w.fx.store, &zap).expect("bind the keys");
    // THEN only the active tenant's agent is accepted
    assert_eq!(bound, 1);
    assert_eq!(zap.user_id_for_key(&active_key), Some("active-agent".to_string()));
    assert_eq!(zap.user_id_for_key(&suspended_key), None);
}

// ── Deleting ────────────────────────────────────────────────────────────────

#[test]
fn given_a_tenant_when_it_is_deleted_then_it_must_first_be_suspended_and_empty_of_agents() {
    // GIVEN tenant Other with an agent
    let w = world();
    let path = format!("/api/tenants/{}", w.other);
    // WHEN it is deleted while active
    let active = w.fx.request("DELETE", &path, "g-admin", None);
    // THEN it is refused
    assert_eq!(active.status, 409);
    // WHEN it is suspended and deleted while it still has its agent
    assert_eq!(
        w.fx.request("POST", &format!("{path}/suspend"), "g-admin", None).status,
        200
    );
    let with_agent = w.fx.request("DELETE", &path, "g-admin", None);
    // THEN it is still refused
    assert_eq!(with_agent.status, 409);
    // WHEN its agent is deleted from inside it, and then the tenant
    let agent =
        w.fx.request_in(w.other, "DELETE", "/api/agents/other-agent", "g-admin", None);
    let deleted = w.fx.request("DELETE", &path, "g-admin", None);
    // THEN the tenant and its users are gone
    assert_eq!(agent.status, 200, "{:?}", agent.body);
    assert_eq!(deleted.status, 200);
    assert!(w.fx.store.get_tenant(w.other).unwrap().is_none());
    assert!(w.fx.store.get_user_by_login("o-admin").unwrap().is_none());
    assert_eq!(
        names(&w.fx.request("GET", "/api/tenants", "g-admin", None)),
        vec!["Global"]
    );
}

#[test]
fn given_the_global_tenant_an_unknown_one_or_a_tenant_admin_when_a_tenant_is_deleted_then_it_is_refused() {
    // GIVEN a suspended, empty tenant
    let w = world();
    let empty = w.fx.add_tenant("Empty");
    w.fx.add_user_in(empty, "e-admin", Level::Admin);
    assert_eq!(w.fx.store.set_tenant_suspended(empty, true).unwrap(), 1);
    // WHEN the global tenant, an unknown tenant, and the empty one by a global operator are deleted
    let global =
        w.fx.request("DELETE", &format!("/api/tenants/{GLOBAL_TENANT_ID}"), "g-admin", None);
    let unknown = w.fx.request("DELETE", "/api/tenants/999999", "g-admin", None);
    let operator =
        w.fx.request("DELETE", &format!("/api/tenants/{empty}"), "g-operator", None);
    // THEN each is refused and every tenant remains
    assert_eq!(global.status, 409);
    assert_eq!(unknown.status, 404);
    assert_eq!(operator.status, 403);
    assert_eq!(w.fx.store.list_tenants().unwrap().len(), 3);
}

// ── Control Panel's server-wide lists ───────────────────────────────────────

#[test]
fn given_a_global_admin_when_it_reads_every_agent_and_user_then_each_carries_its_tenant() {
    // GIVEN agents and users in two tenants
    let w = world();
    w.fx.add_agent("global-agent", true);
    // WHEN a global admin reads the server-wide lists
    let agents = w.fx.request("GET", "/api/control/agents", "g-admin", None);
    let users = w.fx.request("GET", "/api/control/users", "g-admin", None);
    // THEN every agent and user is there with its tenant's id and name
    assert_eq!(agents.status, 200);
    let agent = |id: &str| {
        agents
            .body
            .as_array()
            .expect("a list")
            .iter()
            .find(|agent| agent["agent_id"] == id)
            .unwrap_or_else(|| panic!("agent {id}"))
            .clone()
    };
    assert_eq!(agent("other-agent")["tenant_id"], w.other);
    assert_eq!(agent("other-agent")["tenant_name"], "Other");
    assert_eq!(agent("global-agent")["tenant_name"], "Global");
    assert_eq!(users.status, 200);
    let user = |login: &str| {
        users
            .body
            .as_array()
            .expect("a list")
            .iter()
            .find(|user| user["login"] == login)
            .unwrap_or_else(|| panic!("user {login}"))
            .clone()
    };
    assert_eq!(user("o-admin")["tenant_id"], w.other);
    assert_eq!(user("o-admin")["tenant_name"], "Other");
    assert_eq!(user("thewatcher")["tenant_name"], "Global");
    assert!(user("o-admin").get("password_hash").is_none());
}

#[test]
fn given_callers_other_than_a_global_admin_at_home_when_they_read_the_server_wide_lists_then_they_are_refused() {
    // GIVEN a tenant admin, a global operator and a global admin viewing another tenant
    let w = world();
    for path in ["/api/control/agents", "/api/control/users"] {
        // WHEN each reads a server-wide list
        let tenant_admin = w.fx.request("GET", path, "o-admin", None);
        let operator = w.fx.request("GET", path, "g-operator", None);
        let viewing = w.fx.request_in(w.other, "GET", path, "g-admin", None);
        // THEN each is refused
        assert_eq!(tenant_admin.status, 403, "{path}");
        assert_eq!(operator.status, 403, "{path}");
        assert_eq!(viewing.status, 403, "{path}");
    }
}

fn now_ms() -> i64 {
    i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis()).unwrap()
}
