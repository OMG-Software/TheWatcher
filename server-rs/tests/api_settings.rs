//! `GET/PUT /api/settings`, each tenant's own (ADR-0018), and
//! `GET/PUT /api/control/settings`, the server's retention (port of the
//! settings scenarios of `server_tests/api_server_test.cpp`,
//! `api_access_test.cpp` and `api_validation_test.cpp`).

mod support;

use serde_json::{Value, json};
use support::api::{ApiFixture, GLOBAL_TENANT_ID, Level};
use support::api_config::AccessWorld;
use support::captured_log::CapturedLog;

const ALERT_URL: &str = "https://hooks.slack.com/services/T000/B000/secret";
const REPORT_URL: &str = "https://reports.example.com:8443/in/token?key=abc";
const ALERT_MASK: &str = "https://hooks.slack.com/\u{2026}";
const REPORT_MASK: &str = "https://reports.example.com:8443/\u{2026}";

fn admin_fixture() -> ApiFixture {
    let fx = ApiFixture::new();
    fx.add_user("admin", Level::Admin);
    fx
}

fn world_with_webhooks() -> AccessWorld {
    // GIVEN stored webhook URLs with a secret path
    let w = AccessWorld::new();
    w.store()
        .set_tenant_settings(GLOBAL_TENANT_ID, &[("notifications.webhook_url", ALERT_URL)])
        .unwrap();
    w.store()
        .set_tenant_settings(GLOBAL_TENANT_ID, &[("reports.webhook_url", REPORT_URL)])
        .unwrap();
    w
}

/// The global tenant's setting `key`, or the server's for a retention key.
fn setting(fx: &ApiFixture, key: &str, fallback: &str) -> String {
    if key.contains("retention") {
        return fx.store.get_setting(key, fallback).unwrap();
    }
    fx.store.get_tenant_setting(GLOBAL_TENANT_ID, key, fallback).unwrap()
}

// ── Oversize values (issue #147) ─────────────────────────────────────────────

#[test]
fn given_a_global_admin_when_reports_webhook_url_is_over_2048_bytes_then_it_is_400_and_nothing_is_stored() {
    // GIVEN a logged-in global admin
    let fx = admin_fixture();

    // WHEN reports_webhook_url is longer than 2048 bytes
    let url = format!("http://hooks.example.com/{}", "a".repeat(2048));
    let res = fx.request(
        "PUT",
        "/api/settings",
        "admin",
        Some(&json!({ "reports_webhook_url": url })),
    );

    // THEN the request fails with 400 and nothing is stored
    assert_eq!(res.status, 400);
    assert!(setting(&fx, "reports.webhook_url", "").is_empty());
}

#[test]
fn given_a_global_admin_when_an_oversize_url_comes_with_reports_enabled_then_reports_stay_disabled() {
    // GIVEN a logged-in global admin
    let fx = admin_fixture();

    // WHEN the same request also enables reports
    let url = format!("http://hooks.example.com/{}", "a".repeat(2048));
    let res = fx.request(
        "PUT",
        "/api/settings",
        "admin",
        Some(&json!({ "reports_enabled": true, "reports_webhook_url": url })),
    );

    // THEN reports stay disabled
    assert_eq!(res.status, 400);
    assert_eq!(setting(&fx, "reports.enabled", "false"), "false");
}

#[test]
fn given_a_global_admin_when_the_alert_webhook_url_is_over_2048_bytes_then_it_is_400() {
    // GIVEN a global admin
    let fx = admin_fixture();

    // WHEN a settings webhook url is bounded like the report webhook url
    let url = format!("https://x/{}", "u".repeat(2048));
    let res = fx.request("PUT", "/api/settings", "admin", Some(&json!({ "webhook_url": url })));

    // THEN it is a 400
    assert_eq!(res.status, 400);
}

// ── Reading ──────────────────────────────────────────────────────────────────

#[test]
fn given_malformed_report_settings_when_an_admin_reads_the_settings_then_the_effective_defaults_are_returned() {
    // GIVEN stored reports.hour and reports.day_of_week values that are not valid
    let fx = admin_fixture();
    fx.store
        .set_tenant_settings(GLOBAL_TENANT_ID, &[("reports.hour", "banana")])
        .unwrap();
    fx.store
        .set_tenant_settings(GLOBAL_TENANT_ID, &[("reports.day_of_week", "99")])
        .unwrap();

    // WHEN an admin reads the settings
    let res = fx.request("GET", "/api/settings", "admin", None);

    // THEN the effective defaults are returned
    assert_eq!(res.status, 200);
    assert_eq!(res.body["reports_hour"], 8);
    assert_eq!(res.body["reports_day_of_week"], 1);
}

#[test]
fn given_a_stored_numeric_setting_that_is_not_a_number_when_the_settings_are_read_then_the_default_is_reported() {
    // GIVEN a stored numeric setting that is not a number
    let fx = admin_fixture();
    fx.store
        .set_tenant_settings(GLOBAL_TENANT_ID, &[("offline_after_seconds", "garbage")])
        .unwrap();

    // WHEN the settings are read
    let res = fx.request("GET", "/api/settings", "admin", None);

    // THEN the default is reported (the config default, OFFLINE_AFTER_SECONDS)
    assert_eq!(res.status, 200);
    assert_eq!(res.body["offline_after_seconds"], 60);
}

#[test]
fn given_a_fresh_server_when_an_admin_reads_the_settings_then_every_key_carries_its_default() {
    // GIVEN a fresh server
    let fx = admin_fixture();

    // WHEN an admin reads the settings
    let res = fx.request("GET", "/api/settings", "admin", None);

    // THEN every key is present with its default
    assert_eq!(
        res.body,
        json!({
            "webhook_url": "",
            "offline_after_seconds": 60,
            "escalation_timeout_seconds": 3600,
            "reports_enabled": false,
            "reports_schedule": "daily",
            "reports_hour": 8,
            "reports_day_of_week": 1,
            "reports_webhook_url": "",
            "webhooks_masked": false,
        })
    );
}

#[test]
fn given_viewers_of_the_global_and_another_tenant_when_they_use_the_settings_then_both_are_403() {
    // GIVEN the access world: each tenant's settings are its operators' and admins'
    let w = AccessWorld::new();

    // WHEN a global viewer and a viewer of tenant A read or write the settings
    // THEN both are 403
    for user in ["global_viewer", "a_viewer"] {
        assert_eq!(w.fx.request("GET", "/api/settings", user, None).status, 403, "{user}");
        assert_eq!(
            w.fx.request(
                "PUT",
                "/api/settings",
                user,
                Some(&json!({ "offline_after_seconds": 300 }))
            )
            .status,
            403,
            "{user}"
        );
    }
}

// ── Webhook URLs are secrets ─────────────────────────────────────────────────

#[test]
fn given_stored_webhook_urls_when_a_global_admin_reads_the_settings_then_the_full_urls_are_returned_unmasked() {
    let w = world_with_webhooks();

    // WHEN a global admin reads the settings
    let res = w.fx.request("GET", "/api/settings", "admin", None);

    // THEN the full URLs are returned and nothing is flagged as masked
    assert_eq!(res.status, 200);
    assert_eq!(res.body["webhook_url"], ALERT_URL);
    assert_eq!(res.body["reports_webhook_url"], REPORT_URL);
    assert_eq!(res.body["webhooks_masked"], false);
}

#[test]
fn given_stored_webhook_urls_when_a_global_operator_reads_the_settings_then_only_scheme_and_host_are_shown() {
    let w = world_with_webhooks();

    // WHEN a global operator reads the settings
    let res = w.fx.request("GET", "/api/settings", "g_op", None);

    // THEN only scheme and host are shown and the response says so
    assert_eq!(res.status, 200);
    assert_eq!(res.body["webhook_url"], ALERT_MASK);
    assert_eq!(res.body["reports_webhook_url"], REPORT_MASK);
    assert_eq!(res.body["webhooks_masked"], true);
    assert!(res.body["offline_after_seconds"].is_number());
}

#[test]
fn given_stored_webhook_urls_when_a_global_operator_changes_or_clears_one_then_it_is_403_and_nothing_is_written() {
    let w = world_with_webhooks();

    // WHEN a global operator changes a webhook URL, clears it, or changes it along with other settings
    let change = w.fx.request(
        "PUT",
        "/api/settings",
        "g_op",
        Some(&json!({ "webhook_url": "http://evil.example/hook" })),
    );
    let clear = w.fx.request(
        "PUT",
        "/api/settings",
        "g_op",
        Some(&json!({ "reports_webhook_url": "" })),
    );
    let mixed = w.fx.request(
        "PUT",
        "/api/settings",
        "g_op",
        Some(&json!({ "offline_after_seconds": 300, "webhook_url": "http://evil.example/hook" })),
    );

    // THEN all are 403 and nothing is written, not even the other settings
    assert_eq!(change.status, 403);
    assert_eq!(clear.status, 403);
    assert_eq!(mixed.status, 403);
    assert_eq!(change.body["error"], "only an admin can change webhook URLs");
    assert_eq!(setting(&w.fx, "notifications.webhook_url", ""), ALERT_URL);
    assert_eq!(setting(&w.fx, "reports.webhook_url", ""), REPORT_URL);
    assert_eq!(setting(&w.fx, "offline_after_seconds", "120"), "120");
}

#[test]
fn given_stored_webhook_urls_when_a_global_operator_saves_other_settings_with_the_masks_sent_back_then_the_urls_are_untouched()
 {
    let w = world_with_webhooks();

    // WHEN a global operator saves other settings, with the masked placeholders sent back unchanged
    let res = w.fx.request(
        "PUT",
        "/api/settings",
        "g_op",
        Some(&json!({ "offline_after_seconds": 300, "webhook_url": ALERT_MASK, "reports_webhook_url": REPORT_MASK })),
    );

    // THEN the other setting is saved and the stored URLs are untouched
    assert_eq!(res.status, 200);
    assert_eq!(setting(&w.fx, "offline_after_seconds", ""), "300");
    assert_eq!(setting(&w.fx, "notifications.webhook_url", ""), ALERT_URL);
    assert_eq!(setting(&w.fx, "reports.webhook_url", ""), REPORT_URL);
}

#[test]
fn given_stored_webhook_urls_when_a_global_admin_saves_the_masked_placeholder_back_then_the_real_url_stays() {
    let w = world_with_webhooks();

    // WHEN a global admin saves the masked placeholder back
    let res = w.fx.request(
        "PUT",
        "/api/settings",
        "admin",
        Some(&json!({ "webhook_url": ALERT_MASK })),
    );

    // THEN the placeholder is never stored over the real URL
    assert_eq!(res.status, 200);
    assert_eq!(setting(&w.fx, "notifications.webhook_url", ""), ALERT_URL);
}

#[test]
fn given_stored_webhook_urls_when_a_global_admin_sets_a_new_url_then_it_is_stored() {
    let w = world_with_webhooks();

    // WHEN a global admin sets a new URL
    let res = w.fx.request(
        "PUT",
        "/api/settings",
        "admin",
        Some(&json!({ "webhook_url": "http://new.example/hook" })),
    );

    // THEN it is stored
    assert_eq!(res.status, 200);
    assert_eq!(
        setting(&w.fx, "notifications.webhook_url", ""),
        "http://new.example/hook"
    );
}

#[test]
fn given_a_stored_webhook_url_when_a_global_operator_sends_the_exact_url_and_a_wrong_guess_then_both_get_the_same_403()
{
    // GIVEN a stored webhook URL
    let w = AccessWorld::new();
    w.store()
        .set_tenant_settings(GLOBAL_TENANT_ID, &[("notifications.webhook_url", ALERT_URL)])
        .unwrap();

    // WHEN a global operator sends the exact stored URL, and a wrong guess
    let exact = w.fx.request(
        "PUT",
        "/api/settings",
        "g_op",
        Some(&json!({ "webhook_url": ALERT_URL })),
    );
    let guess = w.fx.request(
        "PUT",
        "/api/settings",
        "g_op",
        Some(&json!({ "webhook_url": format!("{ALERT_URL}x") })),
    );

    // THEN both get the same 403, so the answer reveals nothing
    assert_eq!(exact.status, 403);
    assert_eq!(guess.status, 403);
    assert_eq!(exact.body, guess.body);
}

#[test]
fn given_a_stored_webhook_url_when_a_global_admin_sends_the_exact_url_then_it_is_accepted_unchanged() {
    // GIVEN a stored webhook URL
    let w = AccessWorld::new();
    w.store()
        .set_tenant_settings(GLOBAL_TENANT_ID, &[("notifications.webhook_url", ALERT_URL)])
        .unwrap();

    // WHEN a global admin sends the exact stored URL
    let res = w.fx.request(
        "PUT",
        "/api/settings",
        "admin",
        Some(&json!({ "webhook_url": ALERT_URL })),
    );

    // THEN it is accepted unchanged
    assert_eq!(res.status, 200);
    assert_eq!(setting(&w.fx, "notifications.webhook_url", ""), ALERT_URL);
}

// ── Writing ──────────────────────────────────────────────────────────────────

#[test]
fn given_a_global_admin_when_every_setting_is_saved_then_each_is_stored_and_read_back() {
    // GIVEN a global admin
    let fx = admin_fixture();

    // WHEN every setting is saved
    let body = json!({
        "offline_after_seconds": 300,
        "escalation_timeout_seconds": 7200,
        "reports_enabled": true,
        "reports_schedule": "weekly",
        "reports_hour": 6,
        "reports_day_of_week": 3,
        "webhook_url": "http://hooks.example.com/a",
        "reports_webhook_url": "http://hooks.example.com/r",
    });
    let saved = fx.request("PUT", "/api/settings", "admin", Some(&body));
    let read = fx.request("GET", "/api/settings", "admin", None);

    // THEN each is stored and read back
    assert_eq!(saved.body, json!({ "ok": true }));
    let mut expected = body.as_object().unwrap().clone();
    expected.insert("webhooks_masked".into(), json!(false));
    assert_eq!(read.body, Value::Object(expected));
}

#[test]
fn given_a_global_admin_when_a_setting_is_out_of_range_then_it_is_400_with_the_range_message() {
    // GIVEN a global admin
    let fx = admin_fixture();

    // WHEN settings are out of range
    // THEN each is a 400 naming its range and nothing is stored
    for (key, value, message) in [
        (
            "offline_after_seconds",
            9,
            "offline_after_seconds must be between 10 and 86400",
        ),
        (
            "escalation_timeout_seconds",
            59,
            "escalation_timeout_seconds must be between 60 and 604800",
        ),
        ("reports_hour", 24, "reports_hour must be between 0 and 23"),
        ("reports_day_of_week", 7, "reports_day_of_week must be between 0 and 6"),
    ] {
        let res = fx.request("PUT", "/api/settings", "admin", Some(&json!({ key: value })));
        assert_eq!(res.status, 400, "{key}");
        assert_eq!(res.body["error"], message);
    }
    let schedule = fx.request(
        "PUT",
        "/api/settings",
        "admin",
        Some(&json!({ "reports_schedule": "hourly" })),
    );
    assert_eq!(schedule.status, 400);
    assert_eq!(schedule.body["error"], "reports_schedule must be 'daily' or 'weekly'");
    assert_eq!(setting(&fx, "offline_after_seconds", "unset"), "unset");
}

#[test]
fn given_a_global_admin_when_a_retention_setting_is_out_of_range_then_it_is_400_naming_the_range_and_nothing_is_stored()
{
    // GIVEN a global admin
    let fx = admin_fixture();

    for field in [
        "status_history_retention_days",
        "alerts_retention_days",
        "log_matches_retention_days",
    ] {
        for value in [0, 3651] {
            // WHEN the setting is just outside 1 to 3650 days
            let res = fx.request("PUT", "/api/control/settings", "admin", Some(&json!({ field: value })));

            // THEN it is a 400 that says the range, as for the other numeric settings, and nothing is stored
            assert_eq!(res.status, 400, "{field}={value}");
            assert_eq!(
                res.body["error"],
                format!("{field} must be between 1 and 3650"),
                "{field}={value}"
            );
            assert_eq!(setting(&fx, field, "unset"), "unset", "{field}={value}");
        }
    }
}

#[test]
fn given_a_global_admin_when_a_retention_setting_is_an_integer_past_32_bits_then_it_is_out_of_range_not_wrapped() {
    // GIVEN a global admin
    let fx = admin_fixture();

    // WHEN a retention setting is 2^32 + 1, which a 32-bit conversion turns into 1
    let res = fx.request(
        "PUT",
        "/api/control/settings",
        "admin",
        Some(&json!({ "alerts_retention_days": 4_294_967_297_i64 })),
    );

    // THEN it is out of range like any other value past 3650, and nothing is
    // stored: a one-day retention would delete the history
    assert_eq!(res.status, 400);
    assert_eq!(setting(&fx, "alerts_retention_days", "unset"), "unset");
}

#[test]
fn given_a_global_admin_when_a_retention_setting_is_fractional_then_it_is_400_and_nothing_is_stored() {
    // GIVEN a global admin
    let fx = admin_fixture();

    // WHEN each retention setting carries 1.9
    for field in [
        "status_history_retention_days",
        "alerts_retention_days",
        "log_matches_retention_days",
    ] {
        let res = fx.request("PUT", "/api/control/settings", "admin", Some(&json!({ field: 1.9 })));

        // THEN it is 400, not a retention of one day
        assert_eq!(res.status, 400, "{field}");
        assert_eq!(setting(&fx, field, "unset"), "unset", "{field}");
    }
}

#[test]
fn given_a_global_admin_when_a_setting_has_the_wrong_type_then_it_is_400() {
    // GIVEN a global admin
    let fx = admin_fixture();

    // WHEN a setting has the wrong JSON type
    // THEN each is a 400
    for body in [
        json!({ "webhook_url": 5 }),
        json!({ "reports_enabled": "yes" }),
        json!({ "reports_schedule": 1 }),
        json!({ "escalation_timeout_seconds": "x" }),
        json!({ "offline_after_seconds": "60" }),
    ] {
        assert_eq!(
            fx.request("PUT", "/api/settings", "admin", Some(&body)).status,
            400,
            "{body}"
        );
    }
}

#[test]
fn given_a_global_admin_when_settings_integers_are_fractional_then_each_is_400() {
    // GIVEN an admin session
    let fx = admin_fixture();

    // WHEN settings fields carry 3.5
    // THEN each is a 400
    for field in [
        "offline_after_seconds",
        "escalation_timeout_seconds",
        "reports_hour",
        "reports_day_of_week",
    ] {
        let res = fx.request("PUT", "/api/settings", "admin", Some(&json!({ field: 3.5 })));
        assert_eq!(res.status, 400, "{field}");
    }
}

#[test]
fn given_a_global_admin_when_the_body_is_text_plain_or_not_json_then_it_is_415_or_400() {
    // GIVEN a global admin
    let fx = admin_fixture();

    // WHEN the body is text/plain or malformed JSON
    let plain = support::api_config::send_raw(&fx, "PUT", "/api/settings", "admin", "text/plain", "{}");
    let malformed = support::api_config::send_raw(&fx, "PUT", "/api/settings", "admin", "application/json", "{");

    // THEN they are 415 and 400
    assert_eq!(plain, 415);
    assert_eq!(malformed, 400);
}

// ── All or nothing (PR #203 review) ──────────────────────────────────────────

#[test]
fn given_a_global_admin_when_a_valid_setting_comes_with_an_invalid_schedule_then_it_is_400_and_neither_is_stored() {
    // GIVEN a global admin and the stored offline threshold
    let fx = admin_fixture();
    let before = fx
        .store
        .get_tenant_setting(GLOBAL_TENANT_ID, "offline_after_seconds", "unset")
        .unwrap();

    // WHEN a valid offline threshold arrives in the same request as an invalid report schedule
    let reply = fx.request(
        "PUT",
        "/api/settings",
        "admin",
        Some(&json!({ "offline_after_seconds": 120, "reports_schedule": "hourly" })),
    );

    // THEN the request is refused and the valid field was not applied either
    assert_eq!(reply.status, 400);
    assert_eq!(
        fx.store
            .get_tenant_setting(GLOBAL_TENANT_ID, "offline_after_seconds", "unset")
            .unwrap(),
        before
    );
}

#[test]
fn given_a_global_admin_when_several_valid_settings_are_saved_then_all_of_them_are_stored() {
    // GIVEN a global admin
    let fx = admin_fixture();

    // WHEN several valid settings are saved together
    let reply = fx.request(
        "PUT",
        "/api/settings",
        "admin",
        Some(&json!({
            "offline_after_seconds": 120,
            "reports_enabled": true,
            "reports_schedule": "weekly",
            "reports_hour": 7,
        })),
    );

    // THEN every one is stored
    assert_eq!(reply.status, 200);
    for (key, value) in [
        ("offline_after_seconds", "120"),
        ("reports.enabled", "true"),
        ("reports.schedule", "weekly"),
        ("reports.hour", "7"),
    ] {
        assert_eq!(setting(&fx, key, "unset"), value, "{key}");
    }
}

// ── Each tenant's own settings (ADR-0018) ────────────────────────────────────

#[test]
fn given_a_tenant_admin_when_it_saves_settings_then_they_are_its_tenants_alone() {
    // GIVEN the access world with tenants A and B
    let w = AccessWorld::new();

    // WHEN tenant A's admin saves a webhook URL and an offline timeout
    let saved = w.fx.request(
        "PUT",
        "/api/settings",
        "a_admin",
        Some(&json!({ "webhook_url": "http://hooks.example.com/a", "offline_after_seconds": 300 })),
    );

    // THEN they are tenant A's, A's admin reads them back, and neither the
    // global tenant nor tenant B has them
    assert_eq!(saved.status, 200);
    let store = w.store();
    assert_eq!(
        store
            .get_tenant_setting(w.tenant_a, "notifications.webhook_url", "")
            .unwrap(),
        "http://hooks.example.com/a"
    );
    assert_eq!(
        store
            .get_tenant_setting(w.tenant_a, "offline_after_seconds", "")
            .unwrap(),
        "300"
    );
    for tenant in [GLOBAL_TENANT_ID, w.tenant_b] {
        assert_eq!(
            store
                .get_tenant_setting(tenant, "offline_after_seconds", "unset")
                .unwrap(),
            "unset"
        );
        assert_eq!(
            store
                .get_tenant_setting(tenant, "notifications.webhook_url", "unset")
                .unwrap(),
            "unset"
        );
    }
    let read = w.fx.request("GET", "/api/settings", "a_admin", None);
    assert_eq!(read.body["webhook_url"], "http://hooks.example.com/a");
    assert_eq!(read.body["offline_after_seconds"], 300);
    assert_eq!(read.body["webhooks_masked"], false);
    let other = w.fx.request("GET", "/api/settings", "b_op", None);
    assert_eq!(other.status, 200);
    assert_eq!(other.body["webhook_url"], "");
    assert_eq!(other.body["offline_after_seconds"], 60);
}

#[test]
fn given_a_tenant_operator_when_it_uses_the_settings_then_it_sees_masked_urls_and_changes_only_other_settings() {
    // GIVEN tenant A with a stored alert webhook
    let w = AccessWorld::new();
    w.store()
        .set_tenant_settings(w.tenant_a, &[("notifications.webhook_url", ALERT_URL)])
        .unwrap();

    // WHEN tenant A's operator reads the settings, saves an escalation
    // timeout, and tries to change the webhook
    let read = w.fx.request("GET", "/api/settings", "a_op", None);
    let timeout = w.fx.request(
        "PUT",
        "/api/settings",
        "a_op",
        Some(&json!({ "escalation_timeout_seconds": 600 })),
    );
    let webhook = w.fx.request(
        "PUT",
        "/api/settings",
        "a_op",
        Some(&json!({ "webhook_url": "http://evil.example/hook" })),
    );

    // THEN the URL is masked, the timeout is saved and the webhook is 403
    assert_eq!(read.status, 200);
    assert_eq!(read.body["webhook_url"], ALERT_MASK);
    assert_eq!(read.body["webhooks_masked"], true);
    assert_eq!(timeout.status, 200);
    assert_eq!(
        w.store()
            .get_tenant_setting(w.tenant_a, "escalation_timeout_seconds", "")
            .unwrap(),
        "600"
    );
    assert_eq!(webhook.status, 403);
    assert_eq!(
        w.store()
            .get_tenant_setting(w.tenant_a, "notifications.webhook_url", "")
            .unwrap(),
        ALERT_URL
    );
}

#[test]
fn given_a_global_admin_acting_in_tenant_b_when_it_saves_settings_then_tenant_b_gets_them_and_the_audit_names_it() {
    // GIVEN the access world and a captured log
    let w = AccessWorld::new();
    let log = CapturedLog::new();

    // WHEN the global admin, acting in tenant B, reads and saves its settings
    let saved = w.fx.request_in(
        w.tenant_b,
        "PUT",
        "/api/settings",
        "admin",
        Some(&json!({ "reports_webhook_url": "http://reports.example.com/b", "reports_enabled": true })),
    );
    let read = w.fx.request_in(w.tenant_b, "GET", "/api/settings", "admin", None);

    // THEN tenant B's settings change, the global tenant's do not, and the
    // audit line names the keys and tenant B but not the URL
    assert_eq!(saved.status, 200);
    assert_eq!(read.body["reports_webhook_url"], "http://reports.example.com/b");
    assert_eq!(read.body["reports_enabled"], true);
    assert_eq!(setting(&w.fx, "reports.enabled", "unset"), "unset");
    let text = log.read();
    // Other tests save settings at the same time, and the log has their lines too.
    let tenant = format!("tenant={}", w.tenant_b);
    assert!(
        text.lines().any(|line| {
            [
                "AUDIT event=settings_update",
                "reports.enabled",
                "reports.webhook_url",
                &tenant,
            ]
            .iter()
            .all(|part| line.contains(part))
        }),
        "{text}"
    );
    assert!(!text.contains("reports.example.com/b"), "{text}");
}

#[test]
fn given_a_global_operator_acting_in_tenant_a_when_it_reads_the_settings_then_the_urls_are_masked() {
    // GIVEN tenant A with a stored report webhook
    let w = AccessWorld::new();
    w.store()
        .set_tenant_settings(w.tenant_a, &[("reports.webhook_url", REPORT_URL)])
        .unwrap();

    // WHEN a global operator reads tenant A's settings
    let read = w.fx.request_in(w.tenant_a, "GET", "/api/settings", "g_op", None);

    // THEN it sees what tenant A's operators see
    assert_eq!(read.status, 200);
    assert_eq!(read.body["reports_webhook_url"], REPORT_MASK);
    assert_eq!(read.body["webhooks_masked"], true);
}

#[test]
fn given_a_retention_period_when_it_is_sent_to_the_tenant_settings_then_it_is_400_and_nothing_is_stored() {
    // GIVEN a global admin
    let fx = admin_fixture();

    // WHEN a retention period comes with a tenant setting
    let res = fx.request(
        "PUT",
        "/api/settings",
        "admin",
        Some(&json!({ "offline_after_seconds": 120, "metrics_retention_days": 7 })),
    );

    // THEN it is a 400 pointing at Control Panel's route, and neither is stored
    assert_eq!(res.status, 400);
    assert_eq!(
        res.body["error"],
        "metrics_retention_days is a server setting: change it with PUT /api/control/settings"
    );
    assert_eq!(setting(&fx, "offline_after_seconds", "unset"), "unset");
    assert_eq!(setting(&fx, "metrics_retention_days", "unset"), "unset");
}

// ── Webhook URLs the server would never send to (ADR-0015, ADR-0024) ────────

#[test]
fn given_an_admin_when_it_saves_a_webhook_url_the_server_would_never_send_to_then_it_is_400_and_nothing_is_stored() {
    // GIVEN tenant A's admin
    let w = AccessWorld::new();

    // WHEN it saves an https URL, a private address, loopback by name or
    // number, the cloud metadata address, or a URL with credentials
    for url in [
        "https://hooks.example.com/a",
        "http://10.0.0.5/hook",
        "http://localhost:8080/hook",
        "http://127.0.0.1/hook",
        "http://169.254.169.254/latest",
        "http://user:pass@hooks.example.com/a",
        "not a url",
    ] {
        let res = w.fx.request(
            "PUT",
            "/api/settings",
            "a_admin",
            Some(&json!({ "reports_webhook_url": url })),
        );

        // THEN it is a 400 that says why, and nothing is stored
        assert_eq!(res.status, 400, "{url}");
        assert_eq!(
            res.body["error"],
            "reports_webhook_url must be a plain http:// URL whose host is not a loopback, private or other internal address",
            "{url}"
        );
        assert_eq!(
            w.store()
                .get_tenant_setting(w.tenant_a, "reports.webhook_url", "unset")
                .unwrap(),
            "unset",
            "{url}"
        );
    }
}

#[test]
fn given_a_stored_webhook_when_an_admin_saves_an_empty_url_then_the_webhook_is_off() {
    // GIVEN tenant A with a stored alert webhook
    let w = AccessWorld::new();
    w.store()
        .set_tenant_settings(
            w.tenant_a,
            &[("notifications.webhook_url", "http://hooks.example.com/a")],
        )
        .unwrap();

    // WHEN its admin saves an empty URL
    let res =
        w.fx.request("PUT", "/api/settings", "a_admin", Some(&json!({ "webhook_url": "" })));

    // THEN it is stored empty: the webhook is off
    assert_eq!(res.status, 200);
    assert_eq!(
        w.store()
            .get_tenant_setting(w.tenant_a, "notifications.webhook_url", "unset")
            .unwrap(),
        ""
    );
}

// ── The server's retention, in Control Panel ─────────────────────────────────

#[test]
fn given_a_fresh_server_when_a_global_admin_reads_the_retention_then_every_period_has_its_default() {
    // GIVEN a fresh server
    let fx = admin_fixture();

    // WHEN a global admin reads Control Panel's settings
    let res = fx.request("GET", "/api/control/settings", "admin", None);

    // THEN every retention period has its default
    assert_eq!(res.status, 200);
    assert_eq!(
        res.body,
        json!({
            "metrics_retention_days": 30,
            "status_history_retention_days": 90,
            "alerts_retention_days": 90,
            "log_matches_retention_days": 30,
        })
    );
}

#[test]
fn given_a_global_admin_when_every_retention_period_is_saved_then_each_is_stored_and_read_back() {
    // GIVEN a global admin and a captured log
    let fx = admin_fixture();
    let log = CapturedLog::new();

    // WHEN every period is saved
    let body = json!({
        "metrics_retention_days": 14,
        "status_history_retention_days": 60,
        "alerts_retention_days": 45,
        "log_matches_retention_days": 7,
    });
    let saved = fx.request("PUT", "/api/control/settings", "admin", Some(&body));
    let read = fx.request("GET", "/api/control/settings", "admin", None);

    // THEN each is stored in the server's settings, read back and audited
    assert_eq!(saved.body, json!({ "ok": true }));
    assert_eq!(read.body, body);
    assert_eq!(fx.store.get_setting("alerts_retention_days", "").unwrap(), "45");
    assert!(
        log.read()
            .contains("AUDIT event=server_settings_update outcome=success")
    );
}

#[test]
fn given_one_invalid_retention_period_when_saved_with_a_valid_one_then_it_is_400_and_neither_is_stored() {
    // GIVEN a global admin
    let fx = admin_fixture();

    // WHEN a valid period comes with one out of range
    let res = fx.request(
        "PUT",
        "/api/control/settings",
        "admin",
        Some(&json!({ "metrics_retention_days": 7, "alerts_retention_days": 0 })),
    );

    // THEN it is 400 and nothing is stored
    assert_eq!(res.status, 400);
    assert_eq!(res.body["error"], "alerts_retention_days must be between 1 and 3650");
    assert_eq!(setting(&fx, "metrics_retention_days", "unset"), "unset");
    let metrics = fx.request(
        "PUT",
        "/api/control/settings",
        "admin",
        Some(&json!({ "metrics_retention_days": 366 })),
    );
    assert_eq!(
        metrics.body["error"],
        "metrics_retention_days must be between 1 and 365"
    );
}

#[test]
fn given_anyone_but_a_global_admin_in_the_global_tenant_when_they_use_the_retention_then_it_is_403() {
    // GIVEN the access world
    let w = AccessWorld::new();

    // WHEN a global operator, a tenant admin, and the global admin acting in
    // tenant A read or change the retention
    let body = json!({ "metrics_retention_days": 7 });
    let refused = [
        w.fx.request("GET", "/api/control/settings", "g_op", None),
        w.fx.request("PUT", "/api/control/settings", "g_op", Some(&body)),
        w.fx.request("GET", "/api/control/settings", "a_admin", None),
        w.fx.request("PUT", "/api/control/settings", "a_admin", Some(&body)),
        w.fx.request_in(w.tenant_a, "GET", "/api/control/settings", "admin", None),
        w.fx.request_in(w.tenant_a, "PUT", "/api/control/settings", "admin", Some(&body)),
    ];

    // THEN every one is 403 and nothing is stored
    for (index, res) in refused.iter().enumerate() {
        assert_eq!(res.status, 403, "request {index}");
    }
    assert_eq!(
        w.store().get_setting("metrics_retention_days", "unset").unwrap(),
        "unset"
    );
}
