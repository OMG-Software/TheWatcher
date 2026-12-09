//! Access rules of the agent routes: approval, rejection, deletion, pending
//! enrollments, the Configure modal save and commands (issues #62, #63, #66,
//! #112; port of the agent scenarios of `server_tests/api_access_test.cpp`).
//! The maintenance window scenarios are in `api_maintenance.rs`.

mod support;

use serde_json::json;
use support::api::ApiFixture;
use support::api_agents::{collector_body, revision_of, stored_agent};
use thewatcher::crypto::generate_curve_keypair;

/// A world with two groups, one user per interesting role and a few agents.
struct AccessWorld {
    fx: ApiFixture,
    group_a: i64,
    group_b: i64,
}

fn access_world() -> AccessWorld {
    let fx = ApiFixture::new();
    let group_a = fx.add_group("Group A");
    let group_b = fx.add_group("Group B");
    fx.add_user("admin", "global_admin", &[]);
    fx.add_user("global_viewer", "global_viewer", &[]);
    fx.add_user("g_op", "global_operator", &[]);
    fx.add_user("a_admin", "group_admin", &[group_a]);
    fx.add_user("a_op", "group_operator", &[group_a]);
    fx.add_user("a_viewer", "group_viewer", &[group_a]);
    fx.add_user("b_op", "group_operator", &[group_b]);
    fx.add_agent("agent-a", true, &[group_a]);
    fx.add_agent("agent-b", true, &[group_b]);
    AccessWorld { fx, group_a, group_b }
}

const CONFIGURE_A: &str = "/api/agents/agent-a/collector_config";

// ── #62 group changes through the Configure save ─────────────────────────────

#[test]
fn given_an_agent_in_group_a_when_a_global_admin_moves_it_to_group_b_then_it_is_only_in_group_b_and_the_config_is_saved()
 {
    // GIVEN an agent in group A
    let w = access_world();

    // WHEN a global admin moves it to group B
    let res = w.fx.request(
        "POST",
        CONFIGURE_A,
        "admin",
        Some(&collector_body(45, json!({ "group_ids": [w.group_b] }))),
    );

    // THEN the agent is only in group B and the rest of the config is saved
    assert_eq!(res.status, 200);
    assert_eq!(w.fx.store.get_agent_groups("agent-a").unwrap(), vec![w.group_b]);
    assert_eq!(
        w.fx.store.get_agent("agent-a").unwrap().unwrap().collection_interval,
        45
    );
}

#[test]
fn given_an_agent_in_group_a_when_a_global_admin_saves_a_group_id_that_does_not_exist_then_the_save_is_rejected_as_a_whole()
 {
    // GIVEN an agent in group A
    let w = access_world();

    // WHEN a global admin saves a group id that does not exist
    let res = w.fx.request(
        "POST",
        CONFIGURE_A,
        "admin",
        Some(&collector_body(45, json!({ "group_ids": [999] }))),
    );

    // THEN the save is rejected as a whole
    assert_eq!(res.status, 404);
    assert_eq!(w.fx.store.get_agent_groups("agent-a").unwrap(), vec![w.group_a]);
    assert_eq!(
        w.fx.store.get_agent("agent-a").unwrap().unwrap().collection_interval,
        30
    );
}

#[test]
fn given_an_agent_in_group_a_when_a_group_operator_tries_to_move_it_to_another_group_then_it_is_an_explicit_403_and_nothing_is_saved()
 {
    // GIVEN an agent in group A
    let w = access_world();

    // WHEN a group operator tries to move it to another group
    let res = w.fx.request(
        "POST",
        CONFIGURE_A,
        "a_op",
        Some(&collector_body(45, json!({ "group_ids": [w.group_b] }))),
    );

    // THEN they get an explicit 403 and nothing is saved
    assert_eq!(res.status, 403);
    assert!(res.body["error"].as_str().unwrap().contains("group"));
    assert_eq!(w.fx.store.get_agent_groups("agent-a").unwrap(), vec![w.group_a]);
    assert_eq!(
        w.fx.store.get_agent("agent-a").unwrap().unwrap().collection_interval,
        30
    );
}

#[test]
fn given_an_agent_in_group_a_when_a_group_operator_saves_the_unchanged_group_list_with_other_edits_then_the_save_succeeds()
 {
    // GIVEN an agent in group A
    let w = access_world();

    // WHEN a group operator saves the unchanged group list with other edits
    let res = w.fx.request(
        "POST",
        CONFIGURE_A,
        "a_op",
        Some(&collector_body(45, json!({ "group_ids": [w.group_a] }))),
    );

    // THEN the save succeeds
    assert_eq!(res.status, 200);
    assert_eq!(
        w.fx.store.get_agent("agent-a").unwrap().unwrap().collection_interval,
        45
    );
}

#[test]
fn given_an_agent_when_group_ids_is_not_an_array_of_integers_then_the_save_is_a_400() {
    // GIVEN an agent in group A
    let w = access_world();

    // WHEN group_ids is not an array of integers
    let res = w.fx.request(
        "POST",
        CONFIGURE_A,
        "admin",
        Some(&collector_body(45, json!({ "group_ids": "a" }))),
    );

    // THEN it is a 400
    assert_eq!(res.status, 400);
}

#[test]
fn given_an_agent_in_group_a_when_the_groups_endpoint_gets_unknown_groups_or_an_unknown_agent_then_both_are_404_and_the_groups_are_unchanged()
 {
    // GIVEN an agent in group A
    let w = access_world();

    // WHEN the dedicated groups endpoint is given unknown groups or an unknown agent
    let bad_group = w.fx.request(
        "POST",
        "/api/agents/agent-a/groups",
        "admin",
        Some(&json!({ "group_ids": [999] })),
    );
    let bad_agent = w.fx.request(
        "POST",
        "/api/agents/nobody/groups",
        "admin",
        Some(&json!({ "group_ids": [w.group_a] })),
    );

    // THEN both are 404 and the groups are unchanged
    assert_eq!(bad_group.status, 404);
    assert_eq!(bad_agent.status, 404);
    assert_eq!(w.fx.store.get_agent_groups("agent-a").unwrap(), vec![w.group_a]);
}

// ── #112 the Configure save does not overwrite concurrent edits ──────────────

/// Two operators who both opened the Configure modal of agent-a, and operator
/// B saved a new collection interval first.
fn stale_world() -> (AccessWorld, String) {
    let w = access_world();
    let listed = w.fx.request("GET", "/api/agents", "admin", None);
    let revision = revision_of(&listed, "agent-a");
    assert!(!revision.is_empty());
    let first = w.fx.request(
        "POST",
        CONFIGURE_A,
        "a_op",
        Some(&collector_body(
            99,
            json!({ "config_revision": revision, "group_ids": [w.group_a] }),
        )),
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
            json!({ "config_revision": revision, "runbook_markdown": "A's runbook", "group_ids": [w.group_a] }),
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
    let relisted = w.fx.request("GET", "/api/agents", "admin", None);
    let fresh = revision_of(&relisted, "agent-a");
    let res = w.fx.request(
        "POST",
        CONFIGURE_A,
        "a_admin",
        Some(&collector_body(
            99,
            json!({ "config_revision": fresh, "runbook_markdown": "A's runbook", "group_ids": [w.group_a] }),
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
fn given_an_agent_in_two_groups_when_the_modal_saves_the_full_membership_list_back_then_both_memberships_survive() {
    // GIVEN an agent that belongs to two groups
    let w = access_world();
    w.fx.store.set_agent_groups("agent-a", &[w.group_a, w.group_b]).unwrap();

    // WHEN the modal saves the full membership list back
    let res = w.fx.request(
        "POST",
        CONFIGURE_A,
        "admin",
        Some(&collector_body(30, json!({ "group_ids": [w.group_a, w.group_b] }))),
    );

    // THEN both memberships survive the edit
    assert_eq!(res.status, 200);
    assert_eq!(
        w.fx.store.get_agent_groups("agent-a").unwrap(),
        vec![w.group_a, w.group_b]
    );
}

#[test]
fn given_a_client_that_sends_no_revision_when_it_saves_the_config_then_the_save_is_applied_unconditionally() {
    // GIVEN a client that sends no revision
    let w = access_world();

    // WHEN it saves the config
    let res =
        w.fx.request("POST", CONFIGURE_A, "admin", Some(&collector_body(77, json!({}))));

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
    let w = access_world();
    let listed = w.fx.request("GET", "/api/agents", "admin", None);
    let revision = revision_of(&listed, "agent-a");

    // WHEN someone saves a runbook through the runbook endpoint and the modal then saves
    assert_eq!(
        w.fx.request(
            "POST",
            "/api/agents/agent-a/runbook",
            "admin",
            Some(&json!({ "markdown": "new steps" }))
        )
        .status,
        200
    );
    let res = w.fx.request(
        "POST",
        CONFIGURE_A,
        "a_op",
        Some(&collector_body(
            45,
            json!({ "config_revision": revision, "group_ids": [w.group_a] }),
        )),
    );

    // THEN the modal's save is a 409 and the runbook is kept
    assert_eq!(res.status, 409);
    assert_eq!(
        w.fx.store.get_agent("agent-a").unwrap().unwrap().runbook_markdown,
        "new steps"
    );
}

// ── Stale revision wins over a membership mismatch ───────────────────────────

/// A group A operator who opened the modal, then an admin adds the agent to group B.
fn membership_world() -> (AccessWorld, String) {
    let w = access_world();
    let listed = w.fx.request("GET", "/api/agents", "a_op", None);
    let old_revision = revision_of(&listed, "agent-a");
    w.fx.store.set_agent_groups("agent-a", &[w.group_a, w.group_b]).unwrap();
    (w, old_revision)
}

#[test]
fn given_a_membership_change_after_the_modal_opened_when_the_operator_saves_with_the_old_revision_then_it_is_a_409_not_a_403()
 {
    // GIVEN a group A operator who opened the modal, then an admin adds the agent to group B
    let (w, old_revision) = membership_world();

    // WHEN the operator saves with the old revision and the old membership list
    let res = w.fx.request(
        "POST",
        CONFIGURE_A,
        "a_op",
        Some(&collector_body(
            45,
            json!({ "config_revision": old_revision, "group_ids": [w.group_a] }),
        )),
    );

    // THEN it is a 409 for the stale revision, not a 403
    assert_eq!(res.status, 409);
}

#[test]
fn given_a_membership_change_when_the_operator_sends_the_current_revision_but_a_different_membership_list_then_it_is_a_403()
 {
    // GIVEN a group A operator whose agent was added to group B
    let (w, _) = membership_world();

    // WHEN the operator sends the current revision but a different membership list
    let fresh = w.fx.request("GET", "/api/agents", "admin", None);
    let revision = revision_of(&fresh, "agent-a");
    let res = w.fx.request(
        "POST",
        CONFIGURE_A,
        "a_op",
        Some(&collector_body(
            45,
            json!({ "config_revision": revision, "group_ids": [w.group_a] }),
        )),
    );

    // THEN it is a 403: the membership change is theirs
    assert_eq!(res.status, 403);
}

#[test]
fn given_a_membership_change_when_the_operator_sends_no_revision_and_a_different_membership_list_then_it_is_a_403() {
    // GIVEN a group A operator whose agent was added to group B
    let (w, _) = membership_world();

    // WHEN the operator sends no revision and a different membership list
    let res = w.fx.request(
        "POST",
        CONFIGURE_A,
        "a_op",
        Some(&collector_body(45, json!({ "group_ids": [w.group_a] }))),
    );

    // THEN it is a 403
    assert_eq!(res.status, 403);
}

// ── #63 approval names its groups and is atomic ──────────────────────────────

/// Groups Prod and Dev and a pending agent `new-host` with a CURVE key.
struct ApprovalWorld {
    w: AccessWorld,
    prod: i64,
    dev: i64,
    key: String,
}

fn approval_world() -> ApprovalWorld {
    let w = access_world();
    let prod = w.fx.add_group("Prod");
    let dev = w.fx.add_group("Dev");
    let key = generate_curve_keypair().unwrap().public_key_z85;
    let mut rec = stored_agent("new-host", &key, false);
    rec.hostname = String::new();
    rec.platform = String::new();
    w.fx.store.upsert_agent(&rec).unwrap();
    ApprovalWorld { w, prod, dev, key }
}

const APPROVE: &str = "/api/agents/new-host/approve";

#[test]
fn given_a_pending_agent_when_the_approval_has_no_body_then_it_is_a_400_and_the_agent_is_still_pending() {
    // GIVEN a pending agent
    let a = approval_world();

    // WHEN the approval has no body
    let res = a.w.fx.request("POST", APPROVE, "admin", None);

    // THEN it is a 400 and the agent is still pending
    assert_eq!(res.status, 400);
    assert!(!a.w.fx.store.get_agent("new-host").unwrap().unwrap().approved);
}

#[test]
fn given_a_pending_agent_when_the_body_has_a_malformed_group_list_then_both_are_400_with_no_groups_and_no_zap_key() {
    // GIVEN a pending agent
    let a = approval_world();

    // WHEN the body has a malformed group list
    let not_array =
        a.w.fx
            .request("POST", APPROVE, "admin", Some(&json!({ "group_ids": "Dev" })));
    let missing = a.w.fx.request("POST", APPROVE, "admin", Some(&json!({})));

    // THEN both are 400 and the agent is still pending with no groups and no ZAP key
    assert_eq!(not_array.status, 400);
    assert_eq!(missing.status, 400);
    assert!(!a.w.fx.store.get_agent("new-host").unwrap().unwrap().approved);
    assert!(a.w.fx.store.get_agent_groups("new-host").unwrap().is_empty());
    assert_eq!(a.w.fx.zap.user_id_for_key(&a.key), None);
}

#[test]
fn given_a_pending_agent_when_the_body_names_a_group_that_does_not_exist_then_it_is_a_404_and_the_agent_is_still_pending()
 {
    // GIVEN a pending agent
    let a = approval_world();

    // WHEN the body names a group that does not exist
    let res =
        a.w.fx
            .request("POST", APPROVE, "admin", Some(&json!({ "group_ids": [a.dev, 999] })));

    // THEN it is a 404 and the agent is still pending with no groups
    assert_eq!(res.status, 404);
    assert!(!a.w.fx.store.get_agent("new-host").unwrap().unwrap().approved);
    assert!(a.w.fx.store.get_agent_groups("new-host").unwrap().is_empty());
}

#[test]
fn given_a_pending_agent_when_an_admin_approves_it_into_dev_then_it_is_approved_only_in_dev_and_its_key_is_bound() {
    // GIVEN a pending agent
    let a = approval_world();

    // WHEN an admin approves it into Dev
    let res =
        a.w.fx
            .request("POST", APPROVE, "admin", Some(&json!({ "group_ids": [a.dev] })));

    // THEN it is approved, only in Dev, and its key is bound in ZAP
    assert_eq!(res.status, 200);
    assert!(a.w.fx.store.get_agent("new-host").unwrap().unwrap().approved);
    assert_eq!(a.w.fx.store.get_agent_groups("new-host").unwrap(), vec![a.dev]);
    assert_eq!(a.w.fx.zap.user_id_for_key(&a.key), Some("new-host".to_string()));
}

#[test]
fn given_a_pending_agent_when_an_admin_approves_it_with_an_empty_group_list_then_it_is_approved_with_no_groups() {
    // GIVEN a pending agent
    let a = approval_world();

    // WHEN an admin approves it with an empty group list
    let res =
        a.w.fx
            .request("POST", APPROVE, "admin", Some(&json!({ "group_ids": [] })));

    // THEN it is approved with no groups: visible to global users only
    assert_eq!(res.status, 200);
    assert!(a.w.fx.store.get_agent_groups("new-host").unwrap().is_empty());
}

#[test]
fn given_a_pending_agent_when_it_is_approved_twice_then_the_second_approval_is_a_409_and_the_groups_are_unchanged() {
    // GIVEN a pending agent
    let a = approval_world();

    // WHEN it is approved twice
    let body = json!({ "group_ids": [a.dev] });
    assert_eq!(a.w.fx.request("POST", APPROVE, "admin", Some(&body)).status, 200);
    let again =
        a.w.fx
            .request("POST", APPROVE, "admin", Some(&json!({ "group_ids": [a.prod] })));

    // THEN the second approval is a 409 and the groups are unchanged
    assert_eq!(again.status, 409);
    assert_eq!(a.w.fx.store.get_agent_groups("new-host").unwrap(), vec![a.dev]);
}

#[test]
fn given_a_rejected_agent_when_an_admin_approves_it_then_it_is_a_409_and_the_agent_stays_rejected() {
    // GIVEN a pending agent that was rejected before
    let a = approval_world();
    assert_eq!(
        a.w.fx
            .request("POST", "/api/agents/new-host/reject", "admin", None)
            .status,
        200
    );

    // WHEN an admin approves it
    let res =
        a.w.fx
            .request("POST", APPROVE, "admin", Some(&json!({ "group_ids": [] })));

    // THEN approval is a 409 and the agent stays rejected
    assert_eq!(res.status, 409);
    assert!(a.w.fx.store.get_agent("new-host").unwrap().unwrap().rejected);
}

#[test]
fn given_an_unknown_agent_id_when_an_admin_approves_it_then_it_is_a_404() {
    // GIVEN a world without the agent "ghost"
    let a = approval_world();

    // WHEN an admin approves that id
    let res = a.w.fx.request(
        "POST",
        "/api/agents/ghost/approve",
        "admin",
        Some(&json!({ "group_ids": [] })),
    );

    // THEN it is a 404
    assert_eq!(res.status, 404);
}

// ── #66 read access for viewer roles ─────────────────────────────────────────

#[test]
fn given_a_pending_agent_when_a_global_viewer_lists_pending_enrollments_then_it_is_200_with_data() {
    // GIVEN a pending agent
    let w = access_world();
    w.fx.add_agent("pending-host", false, &[]);

    // WHEN a global viewer lists pending enrollments
    let pending = w.fx.request("GET", "/api/pending-enrollments", "global_viewer", None);

    // THEN it is 200 with data
    assert_eq!(pending.status, 200);
    assert_eq!(pending.body.as_array().unwrap().len(), 1);
}

#[test]
fn given_a_pending_agent_when_a_global_viewer_tries_to_approve_it_then_reading_is_allowed_but_changing_is_not() {
    // GIVEN a pending agent
    let w = access_world();
    w.fx.add_agent("pending-host", false, &[]);

    // WHEN a global viewer tries to approve it
    let res = w.fx.request(
        "POST",
        "/api/agents/pending-host/approve",
        "global_viewer",
        Some(&json!({ "group_ids": [] })),
    );

    // THEN reading is allowed but changing is not
    assert_eq!(res.status, 403);
    assert!(!w.fx.store.get_agent("pending-host").unwrap().unwrap().approved);
}

#[test]
fn given_a_pending_agent_when_a_group_operator_asks_for_pending_enrollments_then_they_are_refused() {
    // GIVEN a pending agent
    let w = access_world();
    w.fx.add_agent("pending-host", false, &[]);

    // WHEN a group operator asks for pending enrollments
    let res = w.fx.request("GET", "/api/pending-enrollments", "a_op", None);

    // THEN they are refused: pending agents belong to no group
    assert_eq!(res.status, 403);
}

// ── Rejecting an agent only works on a pending enrollment ────────────────────

/// A pending agent, an approved agent and a rejected agent.
fn rejection_world() -> AccessWorld {
    let w = access_world();
    w.fx.add_agent("pending-host", false, &[]);
    w.fx.add_agent("rejected-host", false, &[]);
    assert_eq!(
        w.fx.request("POST", "/api/agents/rejected-host/reject", "admin", None)
            .status,
        200
    );
    w
}

#[test]
fn given_a_pending_agent_when_an_admin_rejects_it_then_it_is_rejected() {
    // GIVEN a pending agent
    let w = rejection_world();

    // WHEN an admin rejects the pending agent
    let res = w.fx.request("POST", "/api/agents/pending-host/reject", "admin", None);

    // THEN it is rejected
    assert_eq!(res.status, 200);
    assert!(w.fx.store.get_agent("pending-host").unwrap().unwrap().rejected);
}

#[test]
fn given_no_such_agent_when_an_admin_rejects_it_then_it_is_a_404() {
    // GIVEN no agent "ghost"
    let w = rejection_world();

    // WHEN an admin rejects it
    // THEN it is a 404
    assert_eq!(
        w.fx.request("POST", "/api/agents/ghost/reject", "admin", None).status,
        404
    );
}

#[test]
fn given_an_approved_agent_when_an_admin_rejects_it_then_it_is_a_409_and_the_agent_stays_approved() {
    // GIVEN an approved agent
    let w = rejection_world();

    // WHEN an admin rejects it
    let res = w.fx.request("POST", "/api/agents/agent-a/reject", "admin", None);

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
        w.fx.request("POST", "/api/agents/rejected-host/reject", "admin", None)
            .status,
        409
    );
}

// ── Deleting an agent is an admin action ─────────────────────────────────────

/// Agents in groups A and B.
fn deletion_world() -> AccessWorld {
    let w = access_world();
    w.fx.add_agent("a-1", true, &[w.group_a]);
    w.fx.add_agent("a-2", true, &[w.group_a]);
    w.fx.add_agent("b-1", true, &[w.group_b]);
    w
}

#[test]
fn given_agents_in_two_groups_when_an_operator_deletes_an_agent_then_both_global_and_group_operators_are_refused() {
    // GIVEN agents in groups A and B
    let w = deletion_world();

    // WHEN a global operator or a group operator deletes an agent
    let global_op = w.fx.request("DELETE", "/api/agents/a-1", "g_op", None);
    let group_op = w.fx.request("DELETE", "/api/agents/a-1", "a_op", None);

    // THEN both are refused and the agent is kept
    assert_eq!(global_op.status, 403);
    assert_eq!(group_op.status, 403);
    assert!(w.fx.store.get_agent("a-1").unwrap().is_some());
}

#[test]
fn given_agents_in_two_groups_when_a_group_admin_deletes_an_agent_of_their_own_group_then_it_is_deleted() {
    // GIVEN agents in groups A and B
    let w = deletion_world();

    // WHEN a group admin deletes an agent of their own group
    let res = w.fx.request("DELETE", "/api/agents/a-1", "a_admin", None);

    // THEN it is deleted
    assert_eq!(res.status, 200);
    assert!(w.fx.store.get_agent("a-1").unwrap().is_none());
}

#[test]
fn given_agents_in_two_groups_when_a_group_admin_deletes_an_agent_of_another_group_or_an_unknown_id_then_both_are_403()
{
    // GIVEN agents in groups A and B
    let w = deletion_world();

    // WHEN a group admin deletes an agent of another group, or an unknown id
    let other = w.fx.request("DELETE", "/api/agents/b-1", "a_admin", None);
    let unknown = w.fx.request("DELETE", "/api/agents/ghost", "a_admin", None);

    // THEN both are 403 and nothing is deleted
    assert_eq!(other.status, 403);
    assert_eq!(unknown.status, 403);
    assert!(w.fx.store.get_agent("b-1").unwrap().is_some());
}

#[test]
fn given_agents_in_two_groups_when_a_global_admin_deletes_any_agent_or_an_unknown_id_then_the_agent_is_deleted_and_the_unknown_id_is_a_404()
 {
    // GIVEN agents in groups A and B
    let w = deletion_world();

    // WHEN a global admin deletes any agent or an unknown id
    let other = w.fx.request("DELETE", "/api/agents/b-1", "admin", None);
    let unknown = w.fx.request("DELETE", "/api/agents/ghost", "admin", None);

    // THEN the agent is deleted and the unknown id is a 404
    assert_eq!(other.status, 200);
    assert_eq!(unknown.status, 404);
    assert!(w.fx.store.get_agent("b-1").unwrap().is_none());
}

// ── A command for an offline agent is refused after the access check ─────────

fn offline_world() -> AccessWorld {
    let w = access_world();
    w.fx.agents_reachable.store(false, std::sync::atomic::Ordering::SeqCst);
    w
}

#[test]
fn given_an_offline_agent_in_group_b_when_a_group_a_operator_commands_it_then_they_get_403_so_its_connection_state_is_not_revealed()
 {
    // GIVEN an offline agent in group B and another in group A
    let w = offline_world();

    // WHEN a group A operator commands the group B agent
    let res = w.fx.request("POST", "/api/agents/agent-b/get_status", "a_op", None);

    // THEN they get 403
    assert_eq!(res.status, 403);
}

#[test]
fn given_an_offline_agent_in_group_a_when_a_group_a_operator_commands_it_then_they_get_the_409_that_says_nothing_was_queued()
 {
    // GIVEN an offline agent in group A
    let w = offline_world();

    // WHEN a group A operator commands their own offline agent
    let res = w.fx.request("POST", "/api/agents/agent-a/get_status", "a_op", None);

    // THEN they get the 409 that says the command was not queued
    assert_eq!(res.status, 409);
}

#[test]
fn given_an_offline_agent_in_group_a_when_a_group_viewer_commands_it_then_they_get_403_because_the_role_check_comes_first()
 {
    // GIVEN an offline agent in group A
    let w = offline_world();

    // WHEN a group viewer commands their own offline agent
    let res = w.fx.request("POST", "/api/agents/agent-a/get_status", "a_viewer", None);

    // THEN they get 403: the role check comes first
    assert_eq!(res.status, 403);
}
