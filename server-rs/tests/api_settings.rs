//! `GET/PUT /api/settings` (port of the settings scenarios of
//! `server_tests/api_server_test.cpp`, `api_access_test.cpp` and
//! `api_validation_test.cpp`).

mod support;

use serde_json::{Value, json};
use support::api::{ApiFixture, Level};
use support::api_config::AccessWorld;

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
    w.store().set_setting("notifications.webhook_url", ALERT_URL).unwrap();
    w.store().set_setting("reports.webhook_url", REPORT_URL).unwrap();
    w
}

fn setting(fx: &ApiFixture, key: &str, fallback: &str) -> String {
    fx.store.get_setting(key, fallback).unwrap()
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
    fx.store.set_setting("reports.hour", "banana").unwrap();
    fx.store.set_setting("reports.day_of_week", "99").unwrap();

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
    fx.store.set_setting("offline_after_seconds", "garbage").unwrap();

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
            "metrics_retention_days": 30,
            "status_history_retention_days": 90,
            "alerts_retention_days": 90,
            "log_matches_retention_days": 30,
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
fn given_a_global_viewer_and_the_users_of_other_tenants_when_they_use_the_settings_then_all_are_403() {
    // GIVEN the access world: settings belong to the global tenant, whose operators and admins alone use them
    let w = AccessWorld::new();

    // WHEN a global viewer, and viewers, operators and admins of other tenants read or write the settings
    // THEN all are 403, whatever their level
    for user in ["global_viewer", "a_viewer", "a_op", "a_admin", "b_op"] {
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
        Some(&json!({ "webhook_url": "https://evil.example/hook" })),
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
        Some(&json!({ "offline_after_seconds": 300, "webhook_url": "https://evil.example/hook" })),
    );

    // THEN all are 403 and nothing is written, not even the other settings
    assert_eq!(change.status, 403);
    assert_eq!(clear.status, 403);
    assert_eq!(mixed.status, 403);
    assert_eq!(change.body["error"], "only a global admin can change webhook URLs");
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
        Some(&json!({ "webhook_url": "https://new.example/hook" })),
    );

    // THEN it is stored
    assert_eq!(res.status, 200);
    assert_eq!(
        setting(&w.fx, "notifications.webhook_url", ""),
        "https://new.example/hook"
    );
}

#[test]
fn given_a_stored_webhook_url_when_a_global_operator_sends_the_exact_url_and_a_wrong_guess_then_both_get_the_same_403()
{
    // GIVEN a stored webhook URL
    let w = AccessWorld::new();
    w.store().set_setting("notifications.webhook_url", ALERT_URL).unwrap();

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
    w.store().set_setting("notifications.webhook_url", ALERT_URL).unwrap();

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
        "metrics_retention_days": 14,
        "status_history_retention_days": 60,
        "alerts_retention_days": 45,
        "log_matches_retention_days": 7,
        "reports_enabled": true,
        "reports_schedule": "weekly",
        "reports_hour": 6,
        "reports_day_of_week": 3,
        "webhook_url": "https://hooks.example.com/a",
        "reports_webhook_url": "https://hooks.example.com/r",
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
        (
            "metrics_retention_days",
            366,
            "metrics_retention_days must be between 1 and 365",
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
            let res = fx.request("PUT", "/api/settings", "admin", Some(&json!({ field: value })));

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
        "/api/settings",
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
        let res = fx.request("PUT", "/api/settings", "admin", Some(&json!({ field: 1.9 })));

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
        json!({ "status_history_retention_days": "x" }),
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
        "metrics_retention_days",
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
    let before = fx.store.get_setting("offline_after_seconds", "unset").unwrap();

    // WHEN a valid offline threshold arrives in the same request as an invalid report schedule
    let reply = fx.request(
        "PUT",
        "/api/settings",
        "admin",
        Some(&json!({ "offline_after_seconds": 120, "reports_schedule": "hourly" })),
    );

    // THEN the request is refused and the valid field was not applied either
    assert_eq!(reply.status, 400);
    assert_eq!(fx.store.get_setting("offline_after_seconds", "unset").unwrap(), before);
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
            "alerts_retention_days": 30,
        })),
    );

    // THEN every one is stored
    assert_eq!(reply.status, 200);
    for (key, value) in [
        ("offline_after_seconds", "120"),
        ("reports.enabled", "true"),
        ("reports.schedule", "weekly"),
        ("reports.hour", "7"),
        ("alerts_retention_days", "30"),
    ] {
        assert_eq!(fx.store.get_setting(key, "unset").unwrap(), value, "{key}");
    }
}
