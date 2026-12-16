//! `POST /api/reports/send` (no C++ scenario covers the route beyond the role
//! table of `api_authorization_matrix_test.cpp`; these pin its permissions and
//! its answer without reaching the network). Each tenant has its own report,
//! covering its own agents (ADR-0018).

mod support;

use serde_json::json;
use support::api::GLOBAL_TENANT_ID;
use support::api_config::AccessWorld;
use support::http_listener::HttpListener;

#[test]
fn given_no_report_webhook_when_a_global_tenant_admin_sends_a_report_then_sent_is_false_and_the_report_is_returned() {
    // GIVEN no reports.webhook_url and one approved agent
    let w = AccessWorld::new();

    // WHEN a global-tenant admin sends a report
    let res = w.fx.request("POST", "/api/reports/send", "admin", None);

    // THEN nothing was sent, and the generated report is in the answer:
    // the global tenant's, which has no agents of its own
    assert_eq!(res.status, 200);
    assert_eq!(res.body["sent"], false);
    assert!(res.body["report"].is_object());
    assert_eq!(res.body["report"]["agents"]["total"], 0);
}

#[test]
fn given_two_tenants_with_an_agent_each_when_each_sends_a_report_then_each_report_covers_its_own_tenant() {
    // GIVEN tenants A and B with one agent each
    let w = AccessWorld::new();
    w.fx.add_agent_in(w.tenant_b, "agent-b2", true);

    // WHEN tenant A's operator, and the global admin acting in tenant B, send a report
    let a = w.fx.request("POST", "/api/reports/send", "a_op", None);
    let b = w.fx.request_in(w.tenant_b, "POST", "/api/reports/send", "admin", None);

    // THEN each report covers its own tenant's agents
    assert_eq!(a.status, 200);
    assert_eq!(a.body["report"]["agents"]["total"], 1);
    assert_eq!(b.status, 200);
    assert_eq!(b.body["report"]["agents"]["total"], 2);
}

#[test]
fn given_a_suspended_tenant_when_a_global_admin_working_in_it_sends_a_report_then_it_is_409_and_nothing_is_sent() {
    // GIVEN tenant B suspended, with a report webhook pointing at a listener
    let w = AccessWorld::new();
    let listener = HttpListener::start(1, Some("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"));
    w.store()
        .set_tenant_settings(
            w.tenant_b,
            &[(
                "reports.webhook_url",
                &format!("http://127.0.0.1:{}/hook", listener.port()),
            )],
        )
        .unwrap();
    assert_eq!(w.store().set_tenant_suspended(w.tenant_b, true).unwrap(), 1);

    // WHEN the global admin working in tenant B sends its report
    let res = w.fx.request_in(w.tenant_b, "POST", "/api/reports/send", "admin", None);

    // THEN it is refused as the schedule would skip it, and nothing is sent
    assert_eq!(res.status, 409, "{}", res.body);
    assert_eq!(res.body["error"], "the tenant is suspended; no report is sent");
    assert!(listener.requests().is_empty());
}

#[test]
fn given_a_loopback_report_webhook_when_a_report_is_sent_then_it_is_refused_and_the_listener_gets_nothing() {
    // GIVEN a reports.webhook_url that points at a local listener (a loopback host is refused by
    // the webhook security check, so the digest must not be delivered)
    let w = AccessWorld::new();
    let listener = HttpListener::start(1, Some("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"));
    w.store()
        .set_tenant_settings(
            GLOBAL_TENANT_ID,
            &[(
                "reports.webhook_url",
                &format!("http://127.0.0.1:{}/hook", listener.port()),
            )],
        )
        .unwrap();

    // WHEN a global-tenant operator sends a report
    let res = w.fx.request("POST", "/api/reports/send", "g_op", None);

    // THEN sent is false and the listener received no request
    assert_eq!(res.status, 200);
    assert_eq!(res.body["sent"], false);
    assert!(listener.requests().is_empty());
}

#[test]
fn given_the_users_when_they_send_a_report_then_only_operators_and_admins_may() {
    // GIVEN the access world
    let w = AccessWorld::new();

    // WHEN each user sends a report
    // THEN viewers are refused with 403, and operators and admins of any tenant may
    for user in ["global_viewer", "a_viewer"] {
        let res = w.fx.request("POST", "/api/reports/send", user, None);
        assert_eq!(res.status, 403, "{user}");
        assert_eq!(res.body, json!({ "error": "permission denied" }));
    }
    for user in ["admin", "g_op", "a_admin", "a_op", "b_op"] {
        assert_eq!(
            w.fx.request("POST", "/api/reports/send", user, None).status,
            200,
            "{user}"
        );
    }
    assert_eq!(w.fx.request("POST", "/api/reports/send", "", None).status, 401);
}
