//! The tenant a request acts in (ADR-0018): a user of the global tenant names
//! another tenant in the tenant header and acts there at their own level;
//! anyone else who names another tenant is refused.

mod support;

use serde_json::{Value, json};
use support::api::{ApiFixture, ApiReply, GLOBAL_TENANT_ID, Level, now_ms};
use support::captured_log::CapturedLog;
use thewatcher_server::session_token::public_session_id;
use thewatcher_server::sodium;
use thewatcher_server::store::SessionRecord;

const HOUR_MS: i64 = 3_600_000;

/// The global tenant with an agent, a viewer and an admin; tenant "Other" with
/// an agent and an admin.
struct World {
    fx: ApiFixture,
    other: i64,
    viewer_id: i64,
    admin_id: i64,
}

fn world() -> World {
    let fx = ApiFixture::new();
    let other = fx.add_tenant("Other");
    fx.add_agent_in(GLOBAL_TENANT_ID, "global-agent", true);
    fx.add_agent_in(other, "other-agent", true);
    let viewer_id = fx.add_user("g-viewer", Level::Viewer);
    let admin_id = fx.add_user("g-admin", Level::Admin);
    fx.add_user_in(other, "o-admin", Level::Admin);
    World {
        fx,
        other,
        viewer_id,
        admin_id,
    }
}

/// A password the test knows, made at run time: a test account's, never a
/// real credential.
fn known_password() -> String {
    format!("known-{}", sodium::random_hex(12).expect("random bytes"))
}

fn agent_ids(reply: &ApiReply) -> Vec<String> {
    reply
        .body
        .as_array()
        .expect("a list of agents")
        .iter()
        .map(|agent| agent["agent_id"].as_str().expect("an agent id").to_string())
        .collect()
}

fn silence_on(agent_id: &str) -> Value {
    json!({ "agent_id": agent_id, "reason": "maintenance", "until_ms": now_ms() + HOUR_MS })
}

#[test]
fn given_a_global_admin_without_the_header_when_agents_are_listed_then_only_the_global_tenants_are_there() {
    // GIVEN agents in the global tenant and in another
    let w = world();
    // WHEN a global admin lists agents without naming a tenant
    let reply = w.fx.request("GET", "/api/agents", "g-admin", None);
    // THEN the list is the global tenant's
    assert_eq!(reply.status, 200);
    assert_eq!(agent_ids(&reply), vec!["global-agent"]);
}

#[test]
fn given_a_global_admin_naming_another_tenant_when_it_reads_and_changes_then_it_acts_in_that_tenant() {
    // GIVEN agents in the global tenant and in another
    let w = world();
    // WHEN a global admin names the other tenant, lists its agents and silences one
    let listed = w.fx.request_in(w.other, "GET", "/api/agents", "g-admin", None);
    let read =
        w.fx.request_in(w.other, "GET", "/api/agents/other-agent/history", "g-admin", None);
    let silenced = w.fx.request_in(
        w.other,
        "POST",
        "/api/silences",
        "g-admin",
        Some(&silence_on("other-agent")),
    );
    // THEN it sees that tenant's agents only, and the silence belongs to that tenant
    assert_eq!(listed.status, 200);
    assert_eq!(agent_ids(&listed), vec!["other-agent"]);
    assert_eq!(read.status, 200);
    assert_eq!(silenced.status, 200, "{:?}", silenced.body);
    let silences = w.fx.store.list_silences(w.other).unwrap();
    assert_eq!(silences.len(), 1);
    assert!(w.fx.store.list_silences(GLOBAL_TENANT_ID).unwrap().is_empty());
    // AND the global tenant's agent is out of reach while it acts there
    let global_agent =
        w.fx.request_in(w.other, "GET", "/api/agents/global-agent/history", "g-admin", None);
    assert_eq!(global_agent.status, 403);
}

#[test]
fn given_a_global_viewer_naming_another_tenant_when_it_changes_something_then_its_level_still_applies() {
    // GIVEN a global viewer
    let w = world();
    // WHEN it names the other tenant, reads, and tries to silence an agent there
    let listed = w.fx.request_in(w.other, "GET", "/api/agents", "g-viewer", None);
    let silenced = w.fx.request_in(
        w.other,
        "POST",
        "/api/silences",
        "g-viewer",
        Some(&silence_on("other-agent")),
    );
    // THEN it may read but not change: it acts at its own level, not as an admin there
    assert_eq!(listed.status, 200);
    assert_eq!(silenced.status, 403);
    assert!(w.fx.store.list_silences(w.other).unwrap().is_empty());
}

#[test]
fn given_a_user_of_another_tenant_naming_a_tenant_when_it_calls_a_route_then_only_its_own_is_allowed() {
    // GIVEN an admin of the other tenant
    let w = world();
    // WHEN it names the global tenant, its own tenant, and a tenant that does not exist
    let global = w.fx.request_in(GLOBAL_TENANT_ID, "GET", "/api/agents", "o-admin", None);
    let own = w.fx.request_in(w.other, "GET", "/api/agents", "o-admin", None);
    let unknown = w.fx.request_in(999_999, "GET", "/api/agents", "o-admin", None);
    // THEN another tenant is refused, known or not, and its own is as without the header
    assert_eq!(global.status, 403);
    assert_eq!(unknown.status, 403);
    assert_eq!(own.status, 200);
    assert_eq!(agent_ids(&own), vec!["other-agent"]);
}

#[test]
fn given_a_global_admin_naming_an_unknown_tenant_when_it_calls_a_route_then_it_is_404() {
    // GIVEN a global admin
    let w = world();
    // WHEN it names a tenant that does not exist
    let reply = w.fx.request_in(999_999, "GET", "/api/agents", "g-admin", None);
    // THEN the answer is 404
    assert_eq!(reply.status, 404);
}

#[test]
fn given_a_malformed_tenant_header_when_a_route_is_called_then_it_is_400() {
    // GIVEN a global admin
    let w = world();
    for value in ["abc", "0", "-1", "1.5", " 2x", "99999999999999999999", "+3"] {
        // WHEN the header holds something other than a tenant id
        let reply = w.fx.request_with_tenant(value, "GET", "/api/agents", "g-admin", None);
        // THEN the request is refused as malformed
        assert_eq!(reply.status, 400, "header {value:?}");
    }
}

#[test]
fn given_a_suspended_tenant_when_a_global_admin_names_it_then_it_can_still_be_viewed() {
    // GIVEN a suspended tenant
    let w = world();
    assert_eq!(w.fx.store.set_tenant_suspended(w.other, true).unwrap(), 1);
    // WHEN a global admin names it
    let reply = w.fx.request_in(w.other, "GET", "/api/agents", "g-admin", None);
    // THEN its agents can still be seen, so they can be deleted before the tenant
    assert_eq!(reply.status, 200);
    assert_eq!(agent_ids(&reply), vec!["other-agent"]);
}

#[test]
fn given_a_global_admin_viewing_another_tenant_when_it_changes_its_own_password_then_the_header_does_not_get_in_the_way()
 {
    // GIVEN a global admin with a known password, viewing the other tenant
    let w = world();
    let password = known_password();
    let hash = sodium::hash_password(&password).expect("hash the password");
    let self_id = w.fx.add_user_with_hash("g-self", Level::Admin, &hash);
    // WHEN it changes its own password with the header still naming the other tenant
    let body = json!({ "password": "another-long-password", "current_password": password });
    let reply = w.fx.request_in(
        w.other,
        "PUT",
        &format!("/api/users/{self_id}/password"),
        "g-self",
        Some(&body),
    );
    // THEN the change goes ahead
    assert_eq!(reply.status, 200, "{:?}", reply.body);
}

#[test]
fn given_a_global_admin_viewing_another_tenant_when_it_reads_its_session_then_the_session_names_its_own_tenant() {
    // GIVEN a global admin viewing the other tenant
    let w = world();
    // WHEN it reads its session
    let reply = w.fx.request_in(w.other, "GET", "/api/session", "g-admin", None);
    // THEN the session is still the global tenant's user
    assert_eq!(reply.status, 200);
    assert_eq!(reply.body["tenant_id"], GLOBAL_TENANT_ID);
    assert_eq!(reply.body["global"], true);
}

#[test]
fn given_a_global_admin_viewing_another_tenant_when_it_reads_the_server_retention_then_it_is_refused_as_that_tenant_would_be()
 {
    // GIVEN a global admin
    let w = world();
    // WHEN it reads the server's retention while viewing the other tenant, and then without the header
    let viewing =
        w.fx.request_in(w.other, "GET", "/api/control/settings", "g-admin", None);
    let home = w.fx.request("GET", "/api/control/settings", "g-admin", None);
    // THEN the retention is out of reach in the other tenant, and in reach at home
    assert_eq!(viewing.status, 403);
    assert_eq!(home.status, 200);
}

#[test]
fn given_a_global_admin_viewing_another_tenant_when_it_reads_the_settings_then_it_gets_that_tenants() {
    // GIVEN a global admin, and another tenant with its own offline timeout
    let w = world();
    w.fx.store
        .set_tenant_settings(w.other, &[("offline_after_seconds", "900")])
        .expect("set");
    // WHEN it reads the settings while viewing the other tenant, and then without the header
    let viewing = w.fx.request_in(w.other, "GET", "/api/settings", "g-admin", None);
    let home = w.fx.request("GET", "/api/settings", "g-admin", None);
    // THEN each answer is that tenant's own
    assert_eq!(viewing.status, 200);
    assert_eq!(viewing.body["offline_after_seconds"], 900);
    assert_eq!(home.status, 200);
    assert_eq!(home.body["offline_after_seconds"], 60);
}

#[test]
fn given_a_global_admin_viewing_another_tenant_when_it_creates_a_user_then_the_user_is_that_tenants_and_the_audit_names_the_tenant()
 {
    // GIVEN a captured log and a global admin
    let log = CapturedLog::new();
    let w = world();
    // WHEN it creates a user while viewing the other tenant, and another at home
    let body = json!({ "login": "new@other.test", "password": "a-long-enough-password", "group": "viewer" });
    let viewing = w.fx.request_in(w.other, "POST", "/api/users", "g-admin", Some(&body));
    let body = json!({ "login": "new@global.test", "password": "a-long-enough-password", "group": "viewer" });
    let home = w.fx.request("POST", "/api/users", "g-admin", Some(&body));
    // THEN the first user belongs to the other tenant and the second to the global one
    assert_eq!(viewing.status, 200, "{:?}", viewing.body);
    assert_eq!(home.status, 200, "{:?}", home.body);
    let created =
        w.fx.store
            .get_user_by_login("new@other.test")
            .unwrap()
            .expect("created");
    assert_eq!(created.tenant_id, w.other);
    let created =
        w.fx.store
            .get_user_by_login("new@global.test")
            .unwrap()
            .expect("created");
    assert_eq!(created.tenant_id, GLOBAL_TENANT_ID);
    // AND the audit line names the tenant the admin acted in, only when it is not its own
    log.settle();
    let text = log.read();
    let line = |target: &str| {
        text.lines()
            .find(|line| line.contains("event=user_create") && line.contains(target))
            .unwrap_or_else(|| panic!("an audit line for {target}"))
            .to_string()
    };
    assert!(
        line("new@other.test").contains(&format!("tenant={}", w.other)),
        "{}",
        line("new@other.test")
    );
    assert!(
        !line("new@global.test").contains("tenant="),
        "{}",
        line("new@global.test")
    );
}

#[test]
fn given_a_user_of_another_tenant_naming_the_global_tenant_when_it_is_refused_then_the_denial_is_audited_with_the_tenant()
 {
    // GIVEN a captured log and an admin of the other tenant
    let log = CapturedLog::new();
    let w = world();
    // WHEN it names the global tenant
    let reply = w.fx.request_in(GLOBAL_TENANT_ID, "GET", "/api/agents", "o-admin", None);
    // THEN the denial is audited with its login and the tenant it named
    assert_eq!(reply.status, 403);
    log.settle();
    let text = log.read();
    let denial = text
        .lines()
        .find(|line| line.contains("event=permission_denied"))
        .expect("a denial line");
    assert!(denial.contains("user=\"o-admin\""), "{denial}");
    assert!(denial.contains(&format!("tenant={GLOBAL_TENANT_ID}")), "{denial}");
}

#[test]
fn given_any_tenant_header_when_a_user_reads_its_session_then_the_session_is_its_own() {
    // GIVEN the other tenant's admin, and a global admin
    let w = world();
    // WHEN the tenant admin names the global tenant or sends a malformed value, and the global admin names an
    // unknown tenant, each reading its session
    let named =
        w.fx.request_in(GLOBAL_TENANT_ID, "GET", "/api/session", "o-admin", None);
    let malformed =
        w.fx.request_with_tenant("not-a-tenant", "GET", "/api/session", "o-admin", None);
    let unknown = w.fx.request_in(999_999, "GET", "/api/session", "g-admin", None);
    // THEN the header is not read for it: each gets its own session, in its own tenant
    for (reply, tenant_id) in [(&named, w.other), (&malformed, w.other), (&unknown, GLOBAL_TENANT_ID)] {
        assert_eq!(reply.status, 200, "{:?}", reply.body);
        assert_eq!(reply.body["tenant_id"], tenant_id);
    }
    // AND without a session there is still none
    let anonymous = w.fx.request_in(GLOBAL_TENANT_ID, "GET", "/api/session", "", None);
    assert_eq!(anonymous.status, 401);
}

#[test]
fn given_any_tenant_header_when_a_user_changes_its_own_password_then_the_header_does_not_get_in_the_way() {
    // GIVEN a tenant admin and a global admin, each with a known password
    let w = world();
    let tenant_password = known_password();
    let global_password = known_password();
    let tenant_self = w.fx.add_user_with_hash_in(
        w.other,
        "o-self",
        Level::Admin,
        &sodium::hash_password(&tenant_password).expect("hash"),
    );
    let global_self = w.fx.add_user_with_hash(
        "g-self",
        Level::Admin,
        &sodium::hash_password(&global_password).expect("hash"),
    );
    // WHEN the tenant admin names the global tenant, and the global admin an unknown tenant, each changing its own
    // password
    let tenant_reply = w.fx.request_in(
        GLOBAL_TENANT_ID,
        "PUT",
        &format!("/api/users/{tenant_self}/password"),
        "o-self",
        Some(&json!({ "password": "a-new-long-password", "current_password": tenant_password })),
    );
    let global_reply = w.fx.request_in(
        999_999,
        "PUT",
        &format!("/api/users/{global_self}/password"),
        "g-self",
        Some(&json!({ "password": "a-new-long-password", "current_password": global_password })),
    );
    // THEN both changes go ahead
    assert_eq!(tenant_reply.status, 200, "{:?}", tenant_reply.body);
    assert_eq!(global_reply.status, 200, "{:?}", global_reply.body);
}

#[test]
fn given_a_tenant_admin_naming_another_tenant_when_it_resets_another_users_password_then_it_is_refused() {
    // GIVEN the other tenant's admin, and a global viewer
    let w = world();
    let viewer =
        w.fx.store
            .get_user_by_login("g-viewer")
            .unwrap()
            .expect("the global viewer")
            .user_id;
    // WHEN the tenant admin, naming the global tenant, resets the global viewer's password
    let reply = w.fx.request_in(
        GLOBAL_TENANT_ID,
        "PUT",
        &format!("/api/users/{viewer}/password"),
        "o-admin",
        Some(&json!({ "password": "a-new-long-password" })),
    );
    // THEN only its own password ignores the header: this is refused like any other named tenant
    assert_eq!(reply.status, 403, "{:?}", reply.body);
}

// ── The session header ───────────────────────────────────────────────────────

/// The public id of the fixture session `token-<user>`.
fn session_id_of(user: &str) -> String {
    public_session_id(&format!("token-{user}")).unwrap()
}

/// Sends a request with the session cookie `token` and `session` as the
/// session header's raw value; returns the status (0: no answer).
fn send_with(w: &World, method: &str, path: &str, token: &str, session: &str) -> u16 {
    let cookie = format!("tw_session={token}");
    let headers = [("Cookie", cookie.as_str()), ("X-TheWatcher-Session", session)];
    w.fx.client
        .send(method, path, &headers, Some(("application/json", b"{}")))
        .map_or(0, |reply| reply.status)
}

/// [`send_with`] with `as_user`'s fixture session.
fn send_as(w: &World, method: &str, path: &str, as_user: &str, session: &str) -> u16 {
    send_with(w, method, path, &format!("token-{as_user}"), session)
}

#[test]
fn given_a_signed_in_user_when_their_session_is_read_then_it_gives_its_session_id_and_their_user_id() {
    // GIVEN a global viewer
    let w = world();
    let viewer = w.viewer_id;
    // WHEN they read their session
    let session = w.fx.request("GET", "/api/session", "g-viewer", None);
    // THEN it names the session's public id, the value every request then sends back, and the user's id
    assert_eq!(session.status, 200);
    assert_eq!(session.body["session_id"], session_id_of("g-viewer"));
    assert_eq!(session.body["user_id"], viewer);
}

#[test]
fn given_a_request_made_under_the_session_it_carries_when_it_is_sent_then_it_goes_through() {
    // GIVEN a global admin
    let w = world();
    // WHEN a request made under their session deletes an agent with that session
    let status = send_as(
        &w,
        "DELETE",
        "/api/agents/global-agent",
        "g-admin",
        &session_id_of("g-admin"),
    );
    // THEN it is done
    assert_eq!(status, 200);
    assert!(w.fx.store.get_agent("global-agent").unwrap().is_none());
}

#[test]
fn given_a_request_made_under_one_users_session_when_the_cookie_now_holds_another_users_then_it_is_refused_with_412_and_nothing_changes()
 {
    // GIVEN a request made under the global viewer's session, and a cookie that is now the global admin's (another
    // tab signed in as the admin meanwhile)
    let w = world();
    let viewer = session_id_of("g-viewer");
    // WHEN it goes out with the admin's session
    let deleted = send_as(&w, "DELETE", "/api/agents/global-agent", "g-admin", &viewer);
    let read = send_as(&w, "GET", "/api/agents", "g-admin", &viewer);
    // THEN neither is answered as the admin, and the agent is still there
    assert_eq!(deleted, 412);
    assert_eq!(read, 412);
    assert!(w.fx.store.get_agent("global-agent").unwrap().is_some());
}

#[test]
fn given_a_request_made_under_a_session_when_the_same_user_has_signed_in_again_since_then_it_is_refused_with_412() {
    // GIVEN a request made under the global admin's session, and a new session of the same admin in the cookie
    // (another tab signed out and in again meanwhile)
    let w = world();
    let created_at = now_ms();
    w.fx.store
        .create_session(&SessionRecord {
            token: "token-g-admin-again".to_string(),
            user_id: w.admin_id,
            created_at,
            expires_at: created_at + HOUR_MS,
            ..SessionRecord::default()
        })
        .unwrap();
    let old = session_id_of("g-admin");
    // WHEN it goes out with the new session
    let deleted = send_with(&w, "DELETE", "/api/agents/global-agent", "token-g-admin-again", &old);
    // THEN it is refused, though the user is the same, and the agent is still there; a request made under the new
    // session goes through
    assert_eq!(deleted, 412);
    assert!(w.fx.store.get_agent("global-agent").unwrap().is_some());
    let new = public_session_id("token-g-admin-again").unwrap();
    assert_eq!(send_with(&w, "GET", "/api/agents", "token-g-admin-again", &new), 200);
}

#[test]
fn given_a_session_header_that_is_not_a_session_id_when_a_request_carries_it_then_it_is_400() {
    // GIVEN a global admin
    let w = world();
    let upper = session_id_of("g-admin").to_uppercase();
    let short = &session_id_of("g-admin")[..31];
    let not_hex = "g".repeat(32);
    // WHEN a request names a session that is not a session id
    let cases = [
        ("a word", "admin"),
        ("a number", "1"),
        ("one digit short", short),
        ("capitals", upper.as_str()),
        ("not hex", not_hex.as_str()),
    ];
    for (case, value) in cases {
        // THEN it is refused as malformed (the message names the case, not the value: it holds a session id)
        assert_eq!(send_as(&w, "GET", "/api/agents", "g-admin", value), 400, "{case}");
    }
}
