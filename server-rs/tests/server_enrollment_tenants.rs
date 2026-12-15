//! Enrollment with per-tenant tokens (ADR-0021): the token in a request
//! decides the tenant an agent joins, a refused token is refused the same way
//! whatever made it wrong, an approved agent is answered by its approved key
//! whatever token it sends, and each tenant has its own pending queue.

mod support;

use std::time::Duration;

use support::enrollment_client::{enroll, valid_request};
use support::server_fixture::{ServerFixture, ServerFixtureOptions};
use thewatcher::crypto::{CurveKeyPair, generate_curve_keypair};
use thewatcher::proto::{EnrollRequest, EnrollResponse};
use thewatcher_server::access::GLOBAL_TENANT_ID;
use thewatcher_server::store::{AgentRecord, Store};

/// Each request from 127.0.0.1 that gets past the token check starts the
/// per-source rate limit of 1 second, and the per-agent one of 10 seconds; a
/// test sending another waits it out.
const SOURCE_WINDOW: Duration = Duration::from_millis(1100);
const AGENT_WINDOW: Duration = Duration::from_secs(11);

/// The refusal for no token, an unknown token and a suspended tenant's token.
const INVALID_TOKEN: &str = "invalid enrollment token";

struct Fixture(ServerFixture);

impl Fixture {
    fn start() -> Self {
        let mut fixture = ServerFixture::new(&ServerFixtureOptions::with_curve(true));
        fixture.start_and_login();
        Self(fixture)
    }

    fn store(&self) -> &dyn Store {
        self.0.runner.store()
    }

    fn new_tenant(&self, name: &str) -> i64 {
        self.store()
            .create_tenant(name, 1)
            .expect("create the tenant")
            .expect("a free name")
    }

    fn token_of(&self, tenant_id: i64) -> String {
        self.store()
            .get_enrollment_token(tenant_id)
            .expect("read the token")
            .expect("the tenant has a token")
            .token
    }

    fn enroll(&self, request: &EnrollRequest) -> EnrollResponse {
        enroll(&self.0.runner.config.enrollment_address, request).expect("the server answers the enrollment")
    }

    fn agent(&self, agent_id: &str) -> Option<AgentRecord> {
        self.store().get_agent(agent_id).expect("read the agent")
    }

    fn approve(&self, agent_id: &str) {
        assert!(self.store().approve_pending_agent(agent_id).expect("approve the agent"));
    }
}

fn keys() -> CurveKeyPair {
    generate_curve_keypair().expect("generate a key pair")
}

fn wait_out_source_limit() {
    std::thread::sleep(SOURCE_WINDOW);
}

fn wait_out_agent_limit() {
    std::thread::sleep(AGENT_WINDOW);
}

#[test]
fn given_no_token_an_unknown_token_and_a_suspended_tenants_token_when_each_is_sent_then_each_gets_the_same_refusal_and_nothing_is_created()
 {
    // GIVEN a server, and a suspended tenant with its token
    let fx = Fixture::start();
    let paused = fx.new_tenant("Paused");
    let paused_token = fx.token_of(paused);
    assert_eq!(fx.store().set_tenant_suspended(paused, true).unwrap(), 1);

    // WHEN a new agent sends no token, an unknown token, and the suspended tenant's token
    for (agent_id, token) in [
        ("no-token", String::new()),
        ("unknown-token", "f".repeat(48)),
        ("suspended-token", paused_token),
    ] {
        let reply = fx.enroll(&valid_request(agent_id, &keys().public_key_z85, &token));

        // THEN each is refused with the same answer, which says nothing more, and no record is made
        assert!(!reply.approved, "{agent_id}");
        assert_eq!(reply.message, INVALID_TOKEN, "{agent_id}");
        assert_eq!(fx.agent(agent_id), None, "{agent_id}");
    }
}

#[test]
fn given_another_tenants_token_when_a_new_agent_enrolls_with_it_then_it_is_pending_in_that_tenant() {
    // GIVEN a tenant B with its token
    let fx = Fixture::start();
    let b = fx.new_tenant("B");

    // WHEN a new agent enrolls with B's token
    let reply = fx.enroll(&valid_request("joins-b", &keys().public_key_z85, &fx.token_of(b)));

    // THEN it is pending in tenant B, not in the global tenant
    assert!(!reply.approved);
    assert_eq!(reply.message, "pending approval");
    let agent = fx.agent("joins-b").expect("the agent is stored");
    assert_eq!(agent.tenant_id, b);
    assert!(!agent.approved);
    assert_eq!(fx.store().count_pending_agents(b).unwrap(), 1);
    assert_eq!(fx.store().count_pending_agents(GLOBAL_TENANT_ID).unwrap(), 0);
}

#[test]
fn given_an_approved_agent_when_its_tenants_token_is_regenerated_then_it_is_still_answered_approved_with_the_old_token_or_none()
 {
    // GIVEN an approved agent of tenant B, enrolled with B's token
    let fx = Fixture::start();
    let b = fx.new_tenant("B");
    let agent_keys = keys();
    let old_token = fx.token_of(b);
    fx.enroll(&valid_request("kept-agent", &agent_keys.public_key_z85, &old_token));
    fx.approve("kept-agent");

    // WHEN B's token is regenerated and the agent enrolls again, as it does on every start, with the old token
    fx.store()
        .replace_enrollment_token(b, 2)
        .unwrap()
        .expect("tenant B exists");
    wait_out_agent_limit();
    let with_old = fx.enroll(&valid_request("kept-agent", &agent_keys.public_key_z85, &old_token));
    // AND later with no token at all
    wait_out_agent_limit();
    let with_none = fx.enroll(&valid_request("kept-agent", &agent_keys.public_key_z85, ""));

    // THEN both times it is answered approved, with the server's key: its approved key identifies it
    for reply in [&with_old, &with_none] {
        assert!(reply.approved, "{}", reply.message);
        assert_eq!(reply.message, "approved");
        assert_eq!(reply.server_public_key_z85, fx.0.runner.config.server_public_key);
    }
    // AND it stays in tenant B
    assert_eq!(fx.agent("kept-agent").unwrap().tenant_id, b);
}

#[test]
fn given_a_new_agent_when_it_enrolls_with_a_regenerated_tenants_old_token_then_it_is_refused() {
    // GIVEN tenant B whose token was regenerated
    let fx = Fixture::start();
    let b = fx.new_tenant("B");
    let old_token = fx.token_of(b);
    fx.store()
        .replace_enrollment_token(b, 2)
        .unwrap()
        .expect("tenant B exists");

    // WHEN a new agent enrolls with the old token
    let reply = fx.enroll(&valid_request("too-late", &keys().public_key_z85, &old_token));

    // THEN it is refused at once, and nothing is made
    assert_eq!(reply.message, INVALID_TOKEN);
    assert_eq!(fx.agent("too-late"), None);
}

#[test]
fn given_an_approved_agent_of_a_suspended_tenant_when_it_enrolls_then_it_is_told_to_wait_and_after_resume_it_is_approved()
 {
    // GIVEN an approved agent of tenant B, and B suspended
    let fx = Fixture::start();
    let b = fx.new_tenant("B");
    let agent_keys = keys();
    let token = fx.token_of(b);
    fx.enroll(&valid_request("paused-agent", &agent_keys.public_key_z85, &token));
    fx.approve("paused-agent");
    assert_eq!(fx.store().set_tenant_suspended(b, true).unwrap(), 1);

    // WHEN it enrolls again
    wait_out_agent_limit();
    let suspended = fx.enroll(&valid_request("paused-agent", &agent_keys.public_key_z85, &token));

    // THEN it is not approved and gets no server key, but the message is not a rejection, so the agent keeps asking
    assert!(!suspended.approved);
    assert_eq!(
        suspended.message,
        "this agent's tenant is suspended; waiting for it to be resumed"
    );
    assert!(!suspended.message.contains("rejected"));
    assert!(suspended.server_public_key_z85.is_empty());

    // WHEN the tenant is resumed and the agent asks again
    assert_eq!(fx.store().set_tenant_suspended(b, false).unwrap(), 1);
    wait_out_agent_limit();
    let resumed = fx.enroll(&valid_request("paused-agent", &agent_keys.public_key_z85, &token));

    // THEN it is approved
    assert!(resumed.approved, "{}", resumed.message);
}

#[test]
fn given_a_pending_agent_of_one_tenant_when_it_enrolls_with_another_tenants_token_then_it_is_refused_saying_so_and_stays_where_it_is()
 {
    // GIVEN an agent pending in tenant A
    let fx = Fixture::start();
    let a = fx.new_tenant("A");
    let b = fx.new_tenant("B");
    let agent_keys = keys();
    fx.enroll(&valid_request("misplaced", &agent_keys.public_key_z85, &fx.token_of(a)));

    // WHEN it enrolls again with tenant B's token, with the same key
    wait_out_agent_limit();
    let reply = fx.enroll(&valid_request("misplaced", &agent_keys.public_key_z85, &fx.token_of(b)));

    // THEN it is refused with a message that says why and what to do, which is not a rejection
    assert!(!reply.approved);
    assert_eq!(
        reply.message,
        "this agent is enrolled in another tenant; an administrator must delete it there before it can enroll with \
         this token"
    );
    assert!(!reply.message.contains("rejected"));
    // AND it is still pending in tenant A, and tenant B has nothing
    let agent = fx.agent("misplaced").unwrap();
    assert_eq!(agent.tenant_id, a);
    assert!(!agent.approved && !agent.rejected);
    assert_eq!(fx.store().count_pending_agents(b).unwrap(), 0);
}

#[test]
fn given_a_tenant_with_a_full_pending_queue_when_agents_enroll_then_only_that_tenant_refuses_them() {
    // GIVEN tenant A with 1,000 pending agents, and tenant B with none
    let fx = Fixture::start();
    let a = fx.new_tenant("A");
    let b = fx.new_tenant("B");
    for index in 0..1_000 {
        fx.store()
            .upsert_agent(&AgentRecord {
                agent_id: format!("queued-{index}"),
                tenant_id: a,
                ..AgentRecord::default()
            })
            .expect("store a pending agent");
    }

    // WHEN a new agent enrolls with A's token, and another with B's
    let to_a = fx.enroll(&valid_request("one-too-many", &keys().public_key_z85, &fx.token_of(a)));
    wait_out_source_limit();
    let to_b = fx.enroll(&valid_request("first-of-b", &keys().public_key_z85, &fx.token_of(b)));

    // THEN A's queue is full and refuses it, while B takes its agent
    assert_eq!(to_a.message, "pending queue full");
    assert_eq!(fx.agent("one-too-many"), None);
    assert_eq!(to_b.message, "pending approval");
    assert_eq!(fx.agent("first-of-b").unwrap().tenant_id, b);
}
