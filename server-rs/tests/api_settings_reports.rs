//! `POST /api/reports/send` (no C++ scenario covers the route beyond the role
//! table of `api_authorization_matrix_test.cpp`; these pin its permissions and
//! its answer without reaching the network). The report is a global-tenant
//! feature: settings and reports belong to the whole server (ADR-0018).

mod support;

use serde_json::json;
use support::api_config::AccessWorld;
use support::http_listener::HttpListener;

#[test]
fn given_no_report_webhook_when_a_global_tenant_admin_sends_a_report_then_sent_is_false_and_the_report_is_returned() {
    // GIVEN no reports.webhook_url and one approved agent
    let w = AccessWorld::new();

    // WHEN a global-tenant admin sends a report
    let res = w.fx.request("POST", "/api/reports/send", "admin", None);

    // THEN nothing was sent, and the generated report is in the answer
    assert_eq!(res.status, 200);
    assert_eq!(res.body["sent"], false);
    assert!(res.body["report"].is_object());
    assert_eq!(res.body["report"]["agents"]["total"], 2);
}

#[test]
fn given_a_loopback_report_webhook_when_a_report_is_sent_then_it_is_refused_and_the_listener_gets_nothing() {
    // GIVEN a reports.webhook_url that points at a local listener (a loopback host is refused by
    // the webhook security check, so the digest must not be delivered)
    let w = AccessWorld::new();
    let listener = HttpListener::start(1, Some("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"));
    w.store()
        .set_setting(
            "reports.webhook_url",
            &format!("http://127.0.0.1:{}/hook", listener.port()),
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
fn given_the_users_when_they_send_a_report_then_only_global_tenant_operators_and_admins_may() {
    // GIVEN the access world
    let w = AccessWorld::new();

    // WHEN each user sends a report
    // THEN a global viewer and every user of another tenant, whatever their level, is refused with 403
    for user in ["global_viewer", "a_admin", "a_op", "a_viewer", "b_op"] {
        let res = w.fx.request("POST", "/api/reports/send", user, None);
        assert_eq!(res.status, 403, "{user}");
        assert_eq!(res.body, json!({ "error": "permission denied" }));
    }
    assert_eq!(w.fx.request("POST", "/api/reports/send", "", None).status, 401);
}
