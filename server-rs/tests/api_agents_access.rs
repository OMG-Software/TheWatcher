//! Access rules of the agent routes: approval, rejection, deletion, pending
//! enrollments, the Configure modal save and commands (issues #62, #63, #66,
//! #112; port of the agent scenarios of `server_tests/api_access_test.cpp`).
//! Every agent belongs to one tenant and a user reaches only its own tenant's
//! agents (ADR-0018). The maintenance window scenarios are in
//! `api_maintenance.rs`.

mod support;

use serde_json::json;
use support::api_agents::{collector_body, revision_of, stored_agent};
use support::api_config::AccessWorld;
use thewatcher::crypto::generate_curve_keypair;

const CONFIGURE_A: &str = "/api/agents/agent-a/collector_config";

// ── #62 the Configure save knows nothing of groups ───────────────────────────

#[test]
fn given_an_agent_of_tenant_a_when_a_save_still_carries_group_ids_then_they_are_ignored_and_the_config_is_saved() {
    // GIVEN an agent of tenant A and an admin of tenant A
    let w = AccessWorld::new();

    // WHEN the admin saves the config with a group_ids field, as an older dashboard sends it
    let res = w.fx.request(
        "POST",
        CONFIGURE_A,
        "a_admin",
        Some(&collector_body(45, json!({ "group_ids": [999] }))),
    );

    // THEN the field is ignored and the rest of the config is saved
    assert_eq!(res.status, 200);
    let agent = w.fx.store.get_agent("agent-a").unwrap().unwrap();
    assert_eq!(agent.collection_interval, 45);
    assert_eq!(agent.tenant_id, w.tenant_a);
}

#[test]
fn given_an_agent_of_tenant_a_when_a_save_carries_group_ids_that_are_not_an_array_then_they_are_ignored_too() {
    // GIVEN an agent of tenant A
    let w = AccessWorld::new();

    // WHEN a save carries a group_ids that is not an array of integers
    let res = w.fx.request(
        "POST",
        CONFIGURE_A,
        "a_admin",
        Some(&collector_body(45, json!({ "group_ids": "a" }))),
    );

    // THEN it is ignored like any other group_ids: the save succeeds
    assert_eq!(res.status, 200);
}

#[test]
fn given_an_agent_when_the_removed_groups_endpoint_is_posted_then_it_is_a_404_for_everyone_and_nothing_changes() {
    // GIVEN an agent of tenant A
    let w = AccessWorld::new();

    // WHEN the removed groups endpoint is posted to as an admin, or with no session
    let admin = w.fx.request(
        "POST",
        "/api/agents/agent-a/groups",
        "a_admin",
        Some(&json!({ "group_ids": [1] })),
    );
    let anonymous = w.fx.request(
        "POST",
        "/api/agents/agent-a/groups",
        "",
        Some(&json!({ "group_ids": [1] })),
    );

    // THEN the router answers 404 to both, and the agent stays in its tenant
    assert_eq!(admin.status, 404);
    assert_eq!(anonymous.status, 404);
    assert_eq!(w.fx.store.get_agent("agent-a").unwrap().unwrap().tenant_id, w.tenant_a);
}

#[test]
fn given_an_agent_of_tenant_a_when_an_operator_of_another_tenant_saves_its_config_then_it_is_a_403_and_nothing_is_saved()
 {
    // GIVEN an agent of tenant A
    let w = AccessWorld::new();

    // WHEN an operator of tenant B and the global admin save its config
    let tenant_b =
        w.fx.request("POST", CONFIGURE_A, "b_op", Some(&collector_body(45, json!({}))));
    let global =
        w.fx.request("POST", CONFIGURE_A, "admin", Some(&collector_body(45, json!({}))));

    // THEN both get a 403 and nothing is saved
    assert_eq!(tenant_b.status, 403);
    assert_eq!(global.status, 403);
    assert_eq!(
        w.fx.store.get_agent("agent-a").unwrap().unwrap().collection_interval,
        30
    );
}

#[test]
fn given_an_agent_of_tenant_a_when_an_operator_of_its_tenant_saves_other_edits_then_the_save_succeeds() {
    // GIVEN an agent of tenant A
    let w = AccessWorld::new();

    // WHEN an operator of tenant A saves other edits
    let res =
        w.fx.request("POST", CONFIGURE_A, "a_op", Some(&collector_body(45, json!({}))));

    // THEN the save succeeds
    assert_eq!(res.status, 200);
    assert_eq!(
        w.fx.store.get_agent("agent-a").unwrap().unwrap().collection_interval,
        45
    );
}

// ── #112 the Configure save does not overwrite concurrent edits ──────────────

/// Two operators who both opened the Configure modal of agent-a, and operator
/// B saved a new collection interval first.
fn stale_world() -> (AccessWorld, String) {
    let w = AccessWorld::new();
    let listed = w.fx.request("GET", "/api/agents", "a_admin", None);
    let revision = revision_of(&listed, "agent-a");
    assert!(!revision.is_empty());
    let first = w.fx.request(
        "POST",
        CONFIGURE_A,
        "a_op",
        Some(&collector_body(99, json!({ "config_revision": revision }))),
    );
    assert_eq!(first.status, 200);
    (w, revision)
}

#[test]
fn given_operator_b_saved_first_when_operator_a_saves_a_runbook_from_the_older_snapshot_then_a_gets_409_and_b_edit_is_kept()
 {
    // GIVEN two operators who opened the same Configure modal and B saved first
    let (w, revision) = stale_world();

    // WHEN operator A saves a runbook from the older snapshot
    let res = w.fx.request(
        "POST",
        CONFIGURE_A,
        "a_admin",
        Some(&collector_body(
            30,
            json!({ "config_revision": revision, "runbook_markdown": "A's runbook" }),
        )),
    );

    // THEN A gets a 409 and B's interval and A's absent runbook are what is stored
    assert_eq!(res.status, 409);
    let stored = w.fx.store.get_agent("agent-a").unwrap().unwrap();
    assert_eq!(stored.collection_interval, 99);
    assert!(stored.runbook_markdown.is_empty());
}

#[test]
fn given_operator_b_saved_first_when_operator_a_reloads_the_agent_and_saves_again_then_the_save_is_accepted_and_both_edits_are_present()
 {
    // GIVEN two operators who opened the same Configure modal and B saved first
    let (w, revision) = stale_world();

    // WHEN operator A reloads the agent and saves again
    let relisted = w.fx.request("GET", "/api/agents", "a_admin", None);
    let fresh = revision_of(&relisted, "agent-a");
    let res = w.fx.request(
        "POST",
        CONFIGURE_A,
        "a_admin",
        Some(&collector_body(
            99,
            json!({ "config_revision": fresh, "runbook_markdown": "A's runbook" }),
        )),
    );

    // THEN the save is accepted and both edits are present
    assert_ne!(fresh, revision);
    assert_eq!(res.status, 200);
    let stored = w.fx.store.get_agent("agent-a").unwrap().unwrap();
    assert_eq!(stored.collection_interval, 99);
    assert_eq!(stored.runbook_markdown, "A's runbook");
}

#[test]
fn given_a_client_that_sends_no_revision_when_it_saves_the_config_then_the_save_is_applied_unconditionally() {
    // GIVEN a client that sends no revision
    let w = AccessWorld::new();

    // WHEN it saves the config
    let res =
        w.fx.request("POST", CONFIGURE_A, "a_admin", Some(&collector_body(77, json!({}))));

    // THEN the save is applied unconditionally
    assert_eq!(res.status, 200);
    assert_eq!(
        w.fx.store.get_agent("agent-a").unwrap().unwrap().collection_interval,
        77
    );
}

#[test]
fn given_a_modal_that_holds_the_revision_when_the_runbook_endpoint_saves_first_then_the_modal_save_is_a_409_and_the_runbook_is_kept()
 {
    // GIVEN an operator whose Configure modal holds the agent's revision
    let w = AccessWorld::new();
    let listed = w.fx.request("GET", "/api/agents", "a_admin", None);
    let revision = revision_of(&listed, "agent-a");

    // WHEN someone saves a runbook through the runbook endpoint and the modal then saves
    assert_eq!(
        w.fx.request(
            "POST",
            "/api/agents/agent-a/runbook",
            "a_admin",
            Some(&json!({ "markdown": "new steps" }))
        )
        .status,
        200
    );
    let res = w.fx.request(
        "POST",
        CONFIGURE_A,
        "a_op",
        Some(&collector_body(45, json!({ "config_revision": revision }))),
    );

    // THEN the modal's save is a 409 and the runbook is kept
    assert_eq!(res.status, 409);
    assert_eq!(
        w.fx.store.get_agent("agent-a").unwrap().unwrap().runbook_markdown,
        "new steps"
    );
}

#[test]
fn given_a_modal_that_holds_the_revision_when_a_user_changes_groups_then_the_revision_still_matches() {
    // GIVEN an operator whose Configure modal holds the agent's revision
    let w = AccessWorld::new();
    let listed = w.fx.request("GET", "/api/agents", "a_admin", None);
    let revision = revision_of(&listed, "agent-a");

    // WHEN a user of the tenant is put in another group (the revision no longer hashes groups)
    let a_viewer = w.store().get_user_by_login("a_viewer").unwrap().unwrap();
    let operator_group = w.fx.group_id(w.tenant_a, support::api::Level::Operator);
    assert_eq!(
        w.store()
            .add_group_member(w.tenant_a, operator_group, a_viewer.user_id)
            .unwrap(),
        1
    );
    let res = w.fx.request(
        "POST",
        CONFIGURE_A,
        "a_op",
        Some(&collector_body(45, json!({ "config_revision": revision }))),
    );

    // THEN the save with the old revision is accepted
    assert_eq!(res.status, 200);
}

// ── #63 approval is atomic and takes no body ─────────────────────────────────

/// The access world and a pending agent `new-host` of tenant A with a CURVE key.
struct ApprovalWorld {
    w: AccessWorld,
    key: String,
}

fn approval_world() -> ApprovalWorld {
    let w = AccessWorld::new();
    let key = generate_curve_keypair().unwrap().public_key_z85;
    let mut rec = stored_agent("new-host", &key, false);
    rec.hostname = String::new();
    rec.platform = String::new();
    rec.tenant_id = w.tenant_a;
    w.fx.store.upsert_agent(&rec).unwrap();
    ApprovalWorld { w, key }
}

const APPROVE: &str = "/api/agents/new-host/approve";

#[test]
fn given_a_pending_agent_when_the_approval_has_no_body_then_it_is_approved_and_its_key_is_bound() {
    // GIVEN a pending agent of tenant A
    let a = approval_world();

    // WHEN an operator of tenant A approves it with no body
    let res = a.w.fx.request("POST", APPROVE, "a_op", None);

    // THEN it is approved, stays in tenant A and its key is bound in ZAP
    assert_eq!(res.status, 200);
    let agent = a.w.fx.store.get_agent("new-host").unwrap().unwrap();
    assert!(agent.approved);
    assert_eq!(agent.tenant_id, a.w.tenant_a);
    assert_eq!(a.w.fx.zap.user_id_for_key(&a.key), Some("new-host".to_string()));
}

#[test]
fn given_a_pending_agent_when_the_body_holds_a_group_list_then_the_body_is_ignored_and_the_agent_is_approved() {
    // GIVEN a pending agent of tenant A
    let a = approval_world();

    // WHEN an admin approves it with a body that names groups, well formed or not
    let res =
        a.w.fx
            .request("POST", APPROVE, "a_admin", Some(&json!({ "group_ids": "Dev" })));

    // THEN the body is ignored: the agent is approved in its own tenant
    assert_eq!(res.status, 200);
    let agent = a.w.fx.store.get_agent("new-host").unwrap().unwrap();
    assert!(agent.approved);
    assert_eq!(agent.tenant_id, a.w.tenant_a);
}

#[test]
fn given_a_pending_agent_when_an_operator_of_another_tenant_or_a_global_admin_approves_it_then_it_is_a_403_and_the_agent_is_still_pending()
 {
    // GIVEN a pending agent of tenant A
    let a = approval_world();

    // WHEN an operator of tenant B and the global admin approve it
    let tenant_b = a.w.fx.request("POST", APPROVE, "b_op", None);
    let global = a.w.fx.request("POST", APPROVE, "admin", None);

    // THEN both get 403 and the agent is still pending with no ZAP key
    assert_eq!(tenant_b.status, 403);
    assert_eq!(global.status, 403);
    assert!(!a.w.fx.store.get_agent("new-host").unwrap().unwrap().approved);
    assert_eq!(a.w.fx.zap.user_id_for_key(&a.key), None);
}

#[test]
fn given_a_pending_agent_when_it_is_approved_twice_then_the_second_approval_is_a_409_and_the_key_stays_bound() {
    // GIVEN a pending agent
    let a = approval_world();

    // WHEN it is approved twice
    assert_eq!(a.w.fx.request("POST", APPROVE, "a_op", None).status, 200);
    let again = a.w.fx.request("POST", APPROVE, "a_op", None);

    // THEN the second approval is a 409 and the key is still bound to the agent
    assert_eq!(again.status, 409);
    assert_eq!(a.w.fx.zap.user_id_for_key(&a.key), Some("new-host".to_string()));
}

#[test]
fn given_a_rejected_agent_when_an_admin_approves_it_then_it_is_a_409_and_the_agent_stays_rejected() {
    // GIVEN a pending agent that was rejected before
    let a = approval_world();
    assert_eq!(
        a.w.fx
            .request("POST", "/api/agents/new-host/reject", "a_admin", None)
            .status,
        200
    );

    // WHEN an admin approves it
    let res = a.w.fx.request("POST", APPROVE, "a_admin", None);

    // THEN approval is a 409 and the agent stays rejected
    assert_eq!(res.status, 409);
    assert!(a.w.fx.store.get_agent("new-host").unwrap().unwrap().rejected);
}

#[test]
fn given_an_unknown_agent_id_when_an_admin_approves_it_then_it_is_a_404_for_every_tenant() {
    // GIVEN a world without the agent "ghost"
    let a = approval_world();

    // WHEN a tenant admin and the global admin approve that id
    let tenant = a.w.fx.request("POST", "/api/agents/ghost/approve", "a_admin", None);
    let global = a.w.fx.request("POST", "/api/agents/ghost/approve", "admin", None);

    // THEN both get 404: existence is checked before the tenant
    assert_eq!(tenant.status, 404);
    assert_eq!(global.status, 404);
}

// ── #66 read access for viewers ──────────────────────────────────────────────

#[test]
fn given_a_pending_agent_when_a_viewer_of_its_tenant_lists_pending_enrollments_then_it_is_200_with_data() {
    // GIVEN a pending agent of tenant A
    let w = AccessWorld::new();
    w.fx.add_agent_in(w.tenant_a, "pending-host", false);

    // WHEN a viewer of tenant A lists pending enrollments
    let pending = w.fx.request("GET", "/api/pending-enrollments", "a_viewer", None);

    // THEN it is 200 with data
    assert_eq!(pending.status, 200);
    assert_eq!(pending.body.as_array().unwrap().len(), 1);
}

#[test]
fn given_a_pending_agent_when_users_of_other_tenants_list_pending_enrollments_then_they_see_none() {
    // GIVEN a pending agent of tenant A
    let w = AccessWorld::new();
    w.fx.add_agent_in(w.tenant_a, "pending-host", false);

    // WHEN the global viewer and an operator of tenant B list pending enrollments
    let global = w.fx.request("GET", "/api/pending-enrollments", "global_viewer", None);
    let tenant_b = w.fx.request("GET", "/api/pending-enrollments", "b_op", None);

    // THEN neither sees it
    assert_eq!(global.status, 200);
    assert!(global.body.as_array().unwrap().is_empty());
    assert_eq!(tenant_b.status, 200);
    assert!(tenant_b.body.as_array().unwrap().is_empty());
}

#[test]
fn given_a_pending_agent_when_a_viewer_tries_to_approve_it_then_reading_is_allowed_but_changing_is_not() {
    // GIVEN a pending agent of tenant A
    let w = AccessWorld::new();
    w.fx.add_agent_in(w.tenant_a, "pending-host", false);

    // WHEN a viewer of tenant A tries to approve it
    let res =
        w.fx.request("POST", "/api/agents/pending-host/approve", "a_viewer", None);

    // THEN reading is allowed but changing is not
    assert_eq!(res.status, 403);
    assert!(!w.fx.store.get_agent("pending-host").unwrap().unwrap().approved);
}

#[test]
fn given_a_pending_agent_when_an_operator_of_its_tenant_asks_for_pending_enrollments_then_they_see_it() {
    // GIVEN a pending agent of tenant A and one of tenant B
    let w = AccessWorld::new();
    w.fx.add_agent_in(w.tenant_a, "pending-host", false);
    w.fx.add_agent_in(w.tenant_b, "pending-other", false);

    // WHEN an operator of tenant A asks for pending enrollments
    let res = w.fx.request("GET", "/api/pending-enrollments", "a_op", None);

    // THEN they see their tenant's pending agent only
    assert_eq!(res.status, 200);
    assert_eq!(res.body.as_array().unwrap().len(), 1);
    assert_eq!(res.body[0]["agent_id"], "pending-host");
}

// ── Rejecting an agent only works on a pending enrollment ────────────────────

/// A pending agent and a rejected agent of tenant A, besides its approved agent-a.
fn rejection_world() -> AccessWorld {
    let w = AccessWorld::new();
    w.fx.add_agent_in(w.tenant_a, "pending-host", false);
    w.fx.add_agent_in(w.tenant_a, "rejected-host", false);
    assert_eq!(
        w.fx.request("POST", "/api/agents/rejected-host/reject", "a_admin", None)
            .status,
        200
    );
    w
}

#[test]
fn given_a_pending_agent_when_an_operator_of_its_tenant_rejects_it_then_it_is_rejected() {
    // GIVEN a pending agent
    let w = rejection_world();

    // WHEN an operator of its tenant rejects the pending agent
    let res = w.fx.request("POST", "/api/agents/pending-host/reject", "a_op", None);

    // THEN it is rejected
    assert_eq!(res.status, 200);
    assert!(w.fx.store.get_agent("pending-host").unwrap().unwrap().rejected);
}

#[test]
fn given_a_pending_agent_when_a_viewer_or_another_tenants_operator_rejects_it_then_it_is_a_403_and_the_agent_stays_pending()
 {
    // GIVEN a pending agent of tenant A
    let w = rejection_world();

    // WHEN a viewer of tenant A, an operator of tenant B and the global admin reject it
    let viewer =
        w.fx.request("POST", "/api/agents/pending-host/reject", "a_viewer", None);
    let tenant_b = w.fx.request("POST", "/api/agents/pending-host/reject", "b_op", None);
    let global = w.fx.request("POST", "/api/agents/pending-host/reject", "admin", None);

    // THEN all get 403 and the agent stays pending
    assert_eq!(viewer.status, 403);
    assert_eq!(tenant_b.status, 403);
    assert_eq!(global.status, 403);
    let agent = w.fx.store.get_agent("pending-host").unwrap().unwrap();
    assert!(!agent.rejected && !agent.approved);
}

#[test]
fn given_no_such_agent_when_an_admin_rejects_it_then_it_is_a_404() {
    // GIVEN no agent "ghost"
    let w = rejection_world();

    // WHEN an admin rejects it
    // THEN it is a 404
    assert_eq!(
        w.fx.request("POST", "/api/agents/ghost/reject", "a_admin", None).status,
        404
    );
}

#[test]
fn given_an_approved_agent_when_an_admin_rejects_it_then_it_is_a_409_and_the_agent_stays_approved() {
    // GIVEN an approved agent
    let w = rejection_world();

    // WHEN an admin of its tenant rejects it
    let res = w.fx.request("POST", "/api/agents/agent-a/reject", "a_admin", None);

    // THEN it is a 409 and the agent stays approved
    assert_eq!(res.status, 409);
    let agent = w.fx.store.get_agent("agent-a").unwrap().unwrap();
    assert!(agent.approved);
    assert!(!agent.rejected);
}

#[test]
fn given_a_rejected_agent_when_an_admin_rejects_it_again_then_it_is_a_409() {
    // GIVEN a rejected agent
    let w = rejection_world();

    // WHEN an admin rejects it again
    // THEN it is a 409
    assert_eq!(
        w.fx.request("POST", "/api/agents/rejected-host/reject", "a_admin", None)
            .status,
        409
    );
}

// ── Deleting an agent is an admin action ─────────────────────────────────────

/// Agents `a-1` and `a-2` of tenant A, `b-1` of tenant B and `g-1` of the
/// global tenant, besides the world's own.
fn deletion_world() -> AccessWorld {
    let w = AccessWorld::new();
    w.fx.add_agent_in(w.tenant_a, "a-1", true);
    w.fx.add_agent_in(w.tenant_a, "a-2", true);
    w.fx.add_agent_in(w.tenant_b, "b-1", true);
    w.fx.add_agent("g-1", true);
    w
}

#[test]
fn given_agents_in_two_tenants_when_an_operator_deletes_an_agent_then_it_is_refused_for_both_tenants() {
    // GIVEN agents in tenants A and B and the global tenant
    let w = deletion_world();

    // WHEN an operator of tenant A, and the global operator, delete an agent of tenant A
    let tenant_op = w.fx.request("DELETE", "/api/agents/a-1", "a_op", None);
    let global_op = w.fx.request("DELETE", "/api/agents/a-1", "g_op", None);

    // THEN both are refused and the agent is kept
    assert_eq!(tenant_op.status, 403);
    assert_eq!(global_op.status, 403);
    assert!(w.fx.store.get_agent("a-1").unwrap().is_some());
}

#[test]
fn given_agents_in_two_tenants_when_an_admin_deletes_an_agent_of_their_own_tenant_then_it_is_deleted() {
    // GIVEN agents in tenants A and B
    let w = deletion_world();

    // WHEN an admin of tenant A deletes an agent of tenant A
    let res = w.fx.request("DELETE", "/api/agents/a-1", "a_admin", None);

    // THEN it is deleted
    assert_eq!(res.status, 200);
    assert!(w.fx.store.get_agent("a-1").unwrap().is_none());
}

#[test]
fn given_agents_in_two_tenants_when_an_admin_deletes_an_agent_of_another_tenant_then_it_is_403_and_an_unknown_id_is_404()
 {
    // GIVEN agents in tenants A and B
    let w = deletion_world();

    // WHEN an admin of tenant A deletes an agent of tenant B, or an unknown id
    let other = w.fx.request("DELETE", "/api/agents/b-1", "a_admin", None);
    let unknown = w.fx.request("DELETE", "/api/agents/ghost", "a_admin", None);

    // THEN the other tenant's agent is a 403 and kept, and the unknown id a 404 (existence comes first)
    assert_eq!(other.status, 403);
    assert_eq!(unknown.status, 404);
    assert!(w.fx.store.get_agent("b-1").unwrap().is_some());
}

#[test]
fn given_agents_in_several_tenants_when_the_global_admin_deletes_agents_then_only_a_global_tenant_agent_goes() {
    // GIVEN agents in tenants A and B and the global tenant
    let w = deletion_world();

    // WHEN the global admin deletes an agent of tenant B, one of the global tenant, and an unknown id
    let other = w.fx.request("DELETE", "/api/agents/b-1", "admin", None);
    let own = w.fx.request("DELETE", "/api/agents/g-1", "admin", None);
    let unknown = w.fx.request("DELETE", "/api/agents/ghost", "admin", None);

    // THEN until a global user selects a tenant (a later phase), only the global tenant's agent is deleted
    assert_eq!(other.status, 403);
    assert_eq!(own.status, 200);
    assert_eq!(unknown.status, 404);
    assert!(w.fx.store.get_agent("b-1").unwrap().is_some());
    assert!(w.fx.store.get_agent("g-1").unwrap().is_none());
}

// ── A command for an offline agent is refused after the access check ─────────

fn offline_world() -> AccessWorld {
    let w = AccessWorld::new();
    w.fx.agents_reachable.store(false, std::sync::atomic::Ordering::SeqCst);
    w
}

#[test]
fn given_an_offline_agent_of_tenant_b_when_a_tenant_a_operator_commands_it_then_they_get_403_so_its_connection_state_is_not_revealed()
 {
    // GIVEN an offline agent of tenant B and another of tenant A
    let w = offline_world();

    // WHEN a tenant A operator commands the tenant B agent
    let res = w.fx.request("POST", "/api/agents/agent-b/get_status", "a_op", None);

    // THEN they get 403
    assert_eq!(res.status, 403);
}

#[test]
fn given_an_offline_agent_of_tenant_a_when_a_tenant_a_operator_commands_it_then_they_get_the_409_that_says_nothing_was_queued()
 {
    // GIVEN an offline agent of tenant A
    let w = offline_world();

    // WHEN a tenant A operator commands their own offline agent
    let res = w.fx.request("POST", "/api/agents/agent-a/get_status", "a_op", None);

    // THEN they get the 409 that says the command was not queued
    assert_eq!(res.status, 409);
}

#[test]
fn given_an_offline_agent_of_tenant_a_when_a_viewer_commands_it_then_they_get_403_because_the_level_check_comes_first()
{
    // GIVEN an offline agent of tenant A
    let w = offline_world();

    // WHEN a tenant A viewer commands their own offline agent
    let res = w.fx.request("POST", "/api/agents/agent-a/get_status", "a_viewer", None);

    // THEN they get 403: the level check comes first
    assert_eq!(res.status, 403);
}

#[test]
fn given_an_unknown_agent_when_an_operator_commands_it_then_it_is_a_404_whether_or_not_agents_are_reachable() {
    // GIVEN a world where no agent is reachable
    let w = offline_world();

    // WHEN a tenant A operator commands an unknown agent
    let res = w.fx.request("POST", "/api/agents/ghost/get_status", "a_op", None);

    // THEN it is a 404: existence is checked before connection state
    assert_eq!(res.status, 404);
}
