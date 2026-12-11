//! `/api/enrollment-token` (ADR-0021): a tenant's admins, and global admins
//! acting in the tenant, read its enrollment token and replace it. The token
//! is a secret: answers are never cached and the audit line never holds it.

mod support;

use serde_json::Value;
use support::api::{ApiFixture, GLOBAL_TENANT_ID, Level};
use support::captured_log::CapturedLog;
use thewatcher_server::sodium;

const PATH: &str = "/api/enrollment-token";

/// The global tenant with an admin, an operator and a viewer; tenant "Acme"
/// with an admin, an operator and a viewer.
struct World {
    fx: ApiFixture,
    acme: i64,
}

fn world() -> World {
    let fx = ApiFixture::new();
    let acme = fx.add_tenant("Acme");
    fx.add_user("g-admin", Level::Admin);
    fx.add_user("g-operator", Level::Operator);
    fx.add_user("g-viewer", Level::Viewer);
    fx.add_user_in(acme, "a-admin", Level::Admin);
    fx.add_user_in(acme, "a-operator", Level::Operator);
    fx.add_user_in(acme, "a-viewer", Level::Viewer);
    World { fx, acme }
}

impl World {
    fn stored_token(&self, tenant_id: i64) -> String {
        self.fx
            .store
            .get_enrollment_token(tenant_id)
            .expect("read the token")
            .expect("the tenant has a token")
            .token
    }
}

fn token_of(body: &Value) -> String {
    body["token"].as_str().expect("a token").to_string()
}

/// A login no other test uses. The captured log is the whole process's, and
/// every test's fixture has the same tenant ids, so an audit line is told
/// apart by its user.
fn unique_login(prefix: &str) -> String {
    format!("{prefix}-{}", sodium::random_hex(6).expect("random bytes"))
}

/// The audit line of the token regenerate `login` made.
fn regenerate_audit_line(log: &CapturedLog, login: &str) -> String {
    log.settle();
    let text = log.read();
    text.lines()
        .find(|line| {
            line.contains("AUDIT event=enrollment_token_regenerate") && line.contains(&format!("user=\"{login}\""))
        })
        .unwrap_or_else(|| panic!("no audit line of {login}: {text}"))
        .to_string()
}

// ── Reading the token ───────────────────────────────────────────────────────

#[test]
fn given_a_tenant_admin_when_it_reads_the_token_then_it_gets_its_own_tenants_token_and_date() {
    // GIVEN tenant Acme and its admin
    let w = world();

    // WHEN the admin reads the enrollment token
    let reply = w.fx.request("GET", PATH, "a-admin", None);

    // THEN it gets Acme's token and when it was made, not the global tenant's
    assert_eq!(reply.status, 200, "{:?}", reply.body);
    assert_eq!(token_of(&reply.body), w.stored_token(w.acme));
    assert_ne!(token_of(&reply.body), w.stored_token(GLOBAL_TENANT_ID));
    let stored = w.fx.store.get_enrollment_token(w.acme).unwrap().unwrap();
    assert_eq!(reply.body["created_at"], stored.created_at);
}

#[test]
fn given_viewers_and_operators_when_they_read_the_token_then_they_are_refused() {
    // GIVEN viewers and operators of both tenants
    let w = world();

    for user in ["a-viewer", "a-operator", "g-viewer", "g-operator"] {
        // WHEN each reads the token
        let reply = w.fx.request("GET", PATH, user, None);

        // THEN it is refused, without the token
        assert_eq!(reply.status, 403, "{user}");
        assert!(reply.body.get("token").is_none(), "{user}");
    }
}

#[test]
fn given_a_global_admin_acting_in_a_tenant_when_it_reads_the_token_then_it_gets_that_tenants_token() {
    // GIVEN a global admin
    let w = world();

    // WHEN it reads the token at home, and acting in Acme
    let home = w.fx.request("GET", PATH, "g-admin", None);
    let in_acme = w.fx.request_in(w.acme, "GET", PATH, "g-admin", None);

    // THEN each is the token of the tenant it acts in
    assert_eq!(token_of(&home.body), w.stored_token(GLOBAL_TENANT_ID));
    assert_eq!(token_of(&in_acme.body), w.stored_token(w.acme));
}

#[test]
fn given_a_tenant_admin_naming_another_tenant_when_it_reads_the_token_then_it_is_refused() {
    // GIVEN Acme's admin
    let w = world();

    // WHEN it names the global tenant in the tenant header
    let reply = w.fx.request_in(GLOBAL_TENANT_ID, "GET", PATH, "a-admin", None);

    // THEN it is refused
    assert_eq!(reply.status, 403);
}

#[test]
fn given_the_token_when_it_is_read_or_replaced_then_the_answer_is_never_cached() {
    // GIVEN Acme's admin (holding the log, so the audit line of this
    // replacement is not in the log of a test that checks its own)
    let _log = CapturedLog::new();
    let w = world();
    let cookie = "tw_session=token-a-admin";

    // WHEN it reads and replaces the token
    let read = w.fx.client.get(PATH, &[("Cookie", cookie)]).expect("an answer");
    let replaced =
        w.fx.client
            .post_json(PATH, &[("Cookie", cookie)], "")
            .expect("an answer");

    // THEN neither answer may be stored by a browser or a proxy
    for reply in [&read, &replaced] {
        assert_eq!(reply.status, 200, "{}", reply.text());
        assert_eq!(reply.header("Cache-Control"), "no-store");
    }
}

// ── Replacing the token ─────────────────────────────────────────────────────

#[test]
fn given_a_tenant_admin_when_it_replaces_the_token_then_the_answer_is_the_new_one_and_the_old_one_finds_nothing() {
    // GIVEN Acme's admin and its current token
    let log = CapturedLog::new();
    let w = world();
    let old = w.stored_token(w.acme);

    // WHEN the admin replaces it
    let admin = unique_login("a-admin");
    w.fx.add_user_in(w.acme, &admin, Level::Admin);
    let reply = w.fx.request("POST", PATH, &admin, None);

    // THEN the answer is a new token, which reading it again also answers
    assert_eq!(reply.status, 200, "{:?}", reply.body);
    let new = token_of(&reply.body);
    assert_ne!(new, old);
    assert_eq!(new.len(), 48);
    assert_eq!(token_of(&w.fx.request("GET", PATH, "a-admin", None).body), new);
    // AND only the new token finds Acme
    assert_eq!(w.fx.store.find_enrollment_tenant(&old).unwrap(), None);
    assert_eq!(
        w.fx.store.find_enrollment_tenant(&new).unwrap().unwrap().tenant_id,
        w.acme
    );
    // AND the global tenant's token is unchanged
    assert_eq!(
        w.fx.store
            .find_enrollment_tenant(&w.stored_token(GLOBAL_TENANT_ID))
            .unwrap()
            .unwrap()
            .tenant_id,
        GLOBAL_TENANT_ID
    );
    // AND the replacement is audited, with neither token
    let line = regenerate_audit_line(&log, &admin);
    assert!(line.contains("outcome=success"), "{line}");
    let text = log.read();
    assert!(
        !text.contains(&old) && !text.contains(&new),
        "a token was logged: {text}"
    );
}

#[test]
fn given_a_global_admin_acting_in_a_tenant_when_it_replaces_the_token_then_that_tenants_token_changes_and_the_audit_names_it()
 {
    // GIVEN a global admin, and both tenants' tokens
    let log = CapturedLog::new();
    let w = world();
    let global_before = w.stored_token(GLOBAL_TENANT_ID);
    let acme_before = w.stored_token(w.acme);

    // WHEN it replaces the token acting in Acme
    let admin = unique_login("g-admin");
    w.fx.add_user(&admin, Level::Admin);
    let reply = w.fx.request_in(w.acme, "POST", PATH, &admin, None);

    // THEN Acme's token changed and the global tenant's did not
    assert_eq!(reply.status, 200, "{:?}", reply.body);
    assert_ne!(w.stored_token(w.acme), acme_before);
    assert_eq!(w.stored_token(GLOBAL_TENANT_ID), global_before);
    // AND its audit line names the tenant it acted in
    let line = regenerate_audit_line(&log, &admin);
    assert!(line.contains(&format!("tenant={}", w.acme)), "{line}");
}

#[test]
fn given_viewers_and_operators_when_they_replace_the_token_then_they_are_refused_and_it_is_unchanged() {
    // GIVEN Acme's token
    let w = world();
    let before = w.stored_token(w.acme);

    for user in ["a-viewer", "a-operator"] {
        // WHEN a viewer or an operator tries to replace it
        let reply = w.fx.request("POST", PATH, user, None);

        // THEN it is refused, and the token is unchanged
        assert_eq!(reply.status, 403, "{user}");
        assert_eq!(w.stored_token(w.acme), before, "{user}");
    }
}

#[test]
fn given_no_session_when_the_token_is_read_or_replaced_then_authentication_is_required() {
    // GIVEN a server
    let w = world();

    // WHEN no one signed in reads or replaces the token
    // THEN both need a session
    assert_eq!(w.fx.request("GET", PATH, "", None).status, 401);
    assert_eq!(w.fx.request("POST", PATH, "", None).status, 401);
}
