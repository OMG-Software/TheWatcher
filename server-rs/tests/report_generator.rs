//! The fleet digest: JSON shape, schedule, next-run calculation and the
//! notification handed to the worker (issues #49 and #137). Port of
//! `server_tests/report_generator_test.cpp`.

mod support;

use support::captured_log::CapturedLog;
use support::engine::memory_store;
use thewatcher_server::access::GLOBAL_TENANT_ID;
use thewatcher_server::notification_worker::NotificationKind;
use thewatcher_server::report_generator::{
    ReportSchedule, build_report_json, build_report_notification, load_report_last_sent_ms, load_report_schedule,
    next_report_time_ms, report_due, report_retry_delay_ms,
};
use thewatcher_server::store::{AgentRecord, AlertRecord, Store};

const HOUR: i64 = 3_600_000;
const DAY: i64 = 24 * HOUR;

/// 2026-11-23 is a Monday. Returns that day (plus `day_offset` days) at the given UTC hour.
fn monday_at(hour: i64, day_offset: i64) -> i64 {
    // days since 1970-01-01 of 2026-11-23
    const DAYS: i64 = 20780;
    (DAYS + day_offset) * DAY + hour * HOUR
}

fn add_agent(store: &dyn Store, id: &str, connected: bool, maintenance: bool) {
    store
        .upsert_agent(&AgentRecord {
            agent_id: id.to_string(),
            hostname: format!("{id}-host"),
            approved: true,
            connected,
            maintenance,
            last_seen: 1,
            ..AgentRecord::default()
        })
        .expect("insert an agent");
}

fn add_alert(store: &dyn Store, agent: &str, status: &str, created: i64) {
    store
        .insert_alert(&AlertRecord {
            agent_id: agent.to_string(),
            indicator: "cpu".to_string(),
            old_status: "green".to_string(),
            new_status: status.to_string(),
            created_at: created,
            ..AlertRecord::default()
        })
        .expect("insert an alert");
}

#[test]
fn given_four_agents_and_three_open_alerts_when_the_report_is_built_then_counts_severities_and_ranking_are_reported() {
    // GIVEN four agents (one offline, one in maintenance) and three open alerts
    let store = memory_store();
    add_agent(store.as_ref(), "online1", true, false);
    add_agent(store.as_ref(), "online2", true, false);
    add_agent(store.as_ref(), "gone", false, false);
    add_agent(store.as_ref(), "paused", false, true);
    add_alert(store.as_ref(), "gone", "red", 1000);
    add_alert(store.as_ref(), "gone", "amber", 2000);
    add_alert(store.as_ref(), "online1", "yellow", 3000);

    // WHEN the report is built 10 seconds after the oldest alert
    let report = build_report_json(store.as_ref(), GLOBAL_TENANT_ID, 11_000).expect("report");

    // THEN counts, severities and the oldest-alert ranking are reported
    assert_eq!(report["generated_at"], 11_000);
    assert_eq!(report["agents"]["total"], 4);
    assert_eq!(report["agents"]["online"], 2);
    assert_eq!(report["agents"]["offline"], 1);
    assert_eq!(report["agents"]["maintenance"], 1);
    assert_eq!(report["alerts"]["total"], 3);
    assert_eq!(report["alerts"]["red"], 1);
    assert_eq!(report["alerts"]["amber"], 1);
    assert_eq!(report["alerts"]["yellow"], 1);

    let top = report["top_agents_by_alert_age"].as_array().expect("an array");
    assert_eq!(top.len(), 2);
    assert_eq!(top[0]["agent_id"], "gone");
    assert_eq!(top[0]["name"], "gone-host");
    assert_eq!(top[0]["alert_count"], 2);
    assert_eq!(top[0]["oldest_alert_age_seconds"], 10);
    assert_eq!(top[1]["agent_id"], "online1");
}

#[test]
fn given_an_empty_fleet_when_the_report_is_built_then_it_has_zero_counts_and_an_empty_ranking() {
    // GIVEN an empty fleet
    let store = memory_store();

    // WHEN the report is built
    let report = build_report_json(store.as_ref(), GLOBAL_TENANT_ID, 1000).expect("report");

    // THEN the report has zero counts and an empty ranking
    assert_eq!(report["agents"]["total"], 0);
    assert_eq!(report["alerts"]["total"], 0);
    assert!(
        report["top_agents_by_alert_age"]
            .as_array()
            .expect("an array")
            .is_empty()
    );
}

#[test]
fn given_seven_agents_with_alerts_when_the_report_is_built_then_only_the_five_oldest_are_ranked() {
    // GIVEN seven agents, each with one open alert, the oldest first
    let store = memory_store();
    for index in 0..7 {
        let id = format!("agent-{index}");
        add_agent(store.as_ref(), &id, true, false);
        add_alert(store.as_ref(), &id, "red", 1000 + index);
    }

    // WHEN the report is built
    let report = build_report_json(store.as_ref(), GLOBAL_TENANT_ID, 5000).expect("report");

    // THEN the five oldest are ranked, oldest first
    let top = report["top_agents_by_alert_age"].as_array().expect("an array");
    let ids: Vec<&str> = top
        .iter()
        .map(|entry| entry["agent_id"].as_str().expect("a string"))
        .collect();
    assert_eq!(ids, ["agent-0", "agent-1", "agent-2", "agent-3", "agent-4"]);
}

#[test]
fn given_no_report_webhook_when_the_notification_is_built_then_there_is_nothing_to_send() {
    // GIVEN no report webhook
    let store = memory_store();

    // WHEN the notification is built
    // THEN there is nothing to send
    assert!(
        build_report_notification(store.as_ref(), GLOBAL_TENANT_ID, 1000)
            .expect("notification")
            .is_none()
    );
}

#[test]
fn given_a_private_report_webhook_url_when_the_notification_is_built_then_the_security_check_refuses_it() {
    // GIVEN a private report webhook URL
    let store = memory_store();
    store
        .set_tenant_settings(GLOBAL_TENANT_ID, &[("reports.webhook_url", "http://127.0.0.1/hook")])
        .expect("set");

    // WHEN the notification is built
    // THEN the security check refuses it
    assert!(
        build_report_notification(store.as_ref(), GLOBAL_TENANT_ID, 1000)
            .expect("notification")
            .is_none()
    );
}

#[test]
fn given_a_valid_report_webhook_url_when_the_notification_is_built_then_it_targets_the_url_and_makes_a_single_attempt()
{
    // GIVEN a valid report webhook URL
    let store = memory_store();
    store
        .set_tenant_settings(
            GLOBAL_TENANT_ID,
            &[("reports.webhook_url", "http://hooks.example.net:8080/digest")],
        )
        .expect("set");

    // WHEN the notification is built
    let notification = build_report_notification(store.as_ref(), GLOBAL_TENANT_ID, 1234)
        .expect("notification")
        .expect("a notification");

    // THEN it targets the URL, carries the report and makes a single attempt
    assert_eq!(notification.kind, NotificationKind::ReportDigest);
    assert_eq!(notification.target.host, "hooks.example.net");
    assert_eq!(notification.target.port, 8080);
    assert_eq!(notification.target.path, "/digest");
    assert_eq!(notification.tag, 1234);
    assert_eq!(notification.max_attempts, 1);
    assert_eq!(notification.timeout_seconds, 5);
    assert!(
        notification.body.contains("\"generated_at\":1234"),
        "{}",
        notification.body
    );
}

#[test]
fn given_no_schedule_settings_when_the_schedule_is_loaded_then_the_defaults_are_daily_at_0800_utc() {
    // GIVEN no schedule settings
    let store = memory_store();

    // WHEN the schedule is loaded
    let schedule = load_report_schedule(store.as_ref(), GLOBAL_TENANT_ID).expect("schedule");

    // THEN the defaults are daily at 08:00 UTC
    assert!(!schedule.weekly);
    assert_eq!(schedule.hour, 8);
    assert_eq!(schedule.day_of_week, 1);
}

#[test]
fn given_weekly_settings_when_the_schedule_is_loaded_then_they_are_used() {
    // GIVEN weekly settings
    let store = memory_store();
    store
        .set_tenant_settings(GLOBAL_TENANT_ID, &[("reports.schedule", "weekly")])
        .expect("set");
    store
        .set_tenant_settings(GLOBAL_TENANT_ID, &[("reports.hour", "17")])
        .expect("set");
    store
        .set_tenant_settings(GLOBAL_TENANT_ID, &[("reports.day_of_week", "5")])
        .expect("set");

    // WHEN the schedule is loaded
    let schedule = load_report_schedule(store.as_ref(), GLOBAL_TENANT_ID).expect("schedule");

    // THEN they are used
    assert!(schedule.weekly);
    assert_eq!(schedule.hour, 17);
    assert_eq!(schedule.day_of_week, 5);
}

#[test]
fn given_malformed_or_out_of_range_values_when_the_schedule_is_loaded_then_the_defaults_are_used() {
    // GIVEN malformed or out-of-range values
    let store = memory_store();
    store
        .set_tenant_settings(GLOBAL_TENANT_ID, &[("reports.hour", "banana")])
        .expect("set");
    store
        .set_tenant_settings(GLOBAL_TENANT_ID, &[("reports.day_of_week", "9")])
        .expect("set");

    // WHEN the schedule is loaded
    let schedule = load_report_schedule(store.as_ref(), GLOBAL_TENANT_ID).expect("schedule");

    // THEN they fall back to the defaults instead of failing
    assert_eq!(schedule.hour, 8);
    assert_eq!(schedule.day_of_week, 1);
}

#[test]
fn given_an_hour_of_24_when_the_schedule_is_loaded_then_the_default_hour_is_used() {
    // GIVEN an hour of 24
    let store = memory_store();
    store
        .set_tenant_settings(GLOBAL_TENANT_ID, &[("reports.hour", "24")])
        .expect("set");

    // WHEN the schedule is loaded
    // THEN the default hour is used
    assert_eq!(
        load_report_schedule(store.as_ref(), GLOBAL_TENANT_ID)
            .expect("schedule")
            .hour,
        8
    );
}

const DAILY_8: ReportSchedule = ReportSchedule {
    weekly: false,
    hour: 8,
    day_of_week: 1,
};

#[test]
fn given_a_daily_0800_schedule_when_checked_then_it_is_due_inside_the_hour_and_not_outside_it() {
    // GIVEN a daily 08:00 UTC schedule
    // WHEN checked
    // THEN it is due inside the hour and not outside it
    assert!(report_due(&DAILY_8, 0, monday_at(8, 0)));
    assert!(report_due(&DAILY_8, 0, monday_at(8, 0) + HOUR - 1));
    assert!(!report_due(&DAILY_8, 0, monday_at(7, 0) + HOUR - 1));
    assert!(!report_due(&DAILY_8, 0, monday_at(9, 0)));
}

#[test]
fn given_a_digest_already_sent_this_hour_when_checked_after_a_restart_then_it_is_not_sent_again() {
    // GIVEN a digest sent five minutes into the slot
    let sent = monday_at(8, 0) + 5 * 60_000;

    // WHEN checked ten minutes later (a restart)
    // THEN it is not due
    assert!(!report_due(&DAILY_8, sent, sent + 10 * 60_000));
}

#[test]
fn given_a_digest_sent_yesterday_when_checked_the_next_day_then_it_is_due_again() {
    // GIVEN a digest sent half an hour into the slot
    let sent = monday_at(8, 0) + 30 * 60_000;

    // WHEN checked the next day
    // THEN it is due again
    assert!(report_due(&DAILY_8, sent, monday_at(8, 1)));
}

const WEEKLY_MONDAY_8: ReportSchedule = ReportSchedule {
    weekly: true,
    hour: 8,
    day_of_week: 1,
};

#[test]
fn given_a_weekly_monday_schedule_when_checked_then_monday_is_due_and_tuesday_is_not() {
    // GIVEN a weekly Monday 08:00 UTC schedule
    // WHEN checked
    // THEN Monday 08:00 is due, Tuesday 08:00 is not
    assert!(report_due(&WEEKLY_MONDAY_8, 0, monday_at(8, 0)));
    assert!(!report_due(&WEEKLY_MONDAY_8, 0, monday_at(8, 1)));
}

#[test]
fn given_a_digest_sent_last_monday_when_checked_then_next_monday_is_due_but_not_a_few_minutes_later_the_same_day() {
    // GIVEN a weekly Monday 08:00 UTC schedule and a digest sent last Monday
    // WHEN checked
    // THEN the next Monday is due, but not ten minutes after the last one
    assert!(report_due(&WEEKLY_MONDAY_8, monday_at(8, 0), monday_at(8, 7)));
    assert!(!report_due(
        &WEEKLY_MONDAY_8,
        monday_at(8, 0),
        monday_at(8, 0) + 10 * 60_000
    ));
}

#[test]
fn given_a_daily_0800_schedule_when_the_next_run_is_calculated_then_it_is_today_before_0800_and_tomorrow_from_then_on()
{
    // GIVEN a daily 08:00 schedule
    // WHEN the next run is calculated
    // THEN before 08:00 it is today, from 08:00 on it is tomorrow
    assert_eq!(next_report_time_ms(&DAILY_8, monday_at(6, 0)), monday_at(8, 0));
    assert_eq!(next_report_time_ms(&DAILY_8, monday_at(8, 0) - 1), monday_at(8, 0));
    assert_eq!(next_report_time_ms(&DAILY_8, monday_at(8, 0)), monday_at(8, 1));
    assert_eq!(next_report_time_ms(&DAILY_8, monday_at(20, 0)), monday_at(8, 1));
}

#[test]
fn given_a_weekly_friday_1700_schedule_when_the_next_run_is_calculated_then_it_is_the_coming_friday_and_a_week_later_once_passed()
 {
    // GIVEN a weekly Friday 17:00 schedule
    let schedule = ReportSchedule {
        weekly: true,
        hour: 17,
        day_of_week: 5,
    };

    // WHEN the next run is calculated
    // THEN it is the coming Friday, a week later once it has passed
    assert_eq!(next_report_time_ms(&schedule, monday_at(8, 0)), monday_at(17, 4));
    assert_eq!(next_report_time_ms(&schedule, monday_at(17, 4)), monday_at(17, 11));
}

#[test]
fn given_consecutive_failures_when_the_retry_delay_is_calculated_then_it_doubles_from_one_minute_and_is_capped_at_fifteen()
 {
    // GIVEN consecutive digest failures
    // WHEN the retry delay is calculated
    // THEN the delay doubles from one minute and is capped at fifteen
    assert_eq!(report_retry_delay_ms(1), 60_000);
    assert_eq!(report_retry_delay_ms(2), 120_000);
    assert_eq!(report_retry_delay_ms(3), 240_000);
    assert_eq!(report_retry_delay_ms(4), 480_000);
    assert_eq!(report_retry_delay_ms(5), 900_000);
    assert_eq!(report_retry_delay_ms(50), 900_000);
}

#[test]
fn given_a_store_with_reports_last_sent_ms_set_when_it_is_read_then_only_a_whole_non_negative_number_counts() {
    // GIVEN a store with reports.last_sent_ms set
    let store = memory_store();
    let last_sent = |value: Option<&str>| {
        if let Some(value) = value {
            store
                .set_tenant_settings(GLOBAL_TENANT_ID, &[("reports.last_sent_ms", value)])
                .expect("set");
        }
        load_report_last_sent_ms(store.as_ref(), GLOBAL_TENANT_ID).expect("last sent")
    };

    // WHEN it is read
    // THEN only a whole non-negative number counts
    assert_eq!(last_sent(None), 0);
    assert_eq!(last_sent(Some("1700000000000")), 1_700_000_000_000);
    assert_eq!(last_sent(Some("123junk")), 0);
    assert_eq!(last_sent(Some("-5")), 0);
    assert_eq!(last_sent(Some("")), 0);
}

#[test]
fn given_a_report_url_the_client_refuses_when_the_report_is_built_then_the_warning_shows_only_its_scheme_and_host() {
    // GIVEN an https report URL (the client sends plain http only) with a token in its path and query
    let log = CapturedLog::new();
    let store = memory_store();
    store
        .set_tenant_settings(
            GLOBAL_TENANT_ID,
            &[(
                "reports.webhook_url",
                "https://reports.example.com/in/secret-token?key=hunter2",
            )],
        )
        .expect("set");

    // WHEN the report notification is built
    let notification = build_report_notification(store.as_ref(), GLOBAL_TENANT_ID, 1000).expect("build");

    // THEN there is none, and the warning keeps the token out of the log (PR #203 review)
    assert!(notification.is_none());
    log.settle();
    let text = log.read();
    assert!(text.contains("https://reports.example.com"), "{text}");
    assert!(!text.contains("secret-token") && !text.contains("hunter2"), "{text}");
}

// ── Each tenant's own digest (ADR-0018) ──────────────────────────────────────

fn add_agent_in(store: &dyn Store, tenant_id: i64, id: &str) {
    store
        .upsert_agent(&AgentRecord {
            agent_id: id.to_string(),
            tenant_id,
            hostname: format!("{id}-host"),
            approved: true,
            connected: true,
            last_seen: 1,
            ..AgentRecord::default()
        })
        .expect("insert an agent");
}

#[test]
fn given_two_tenants_when_one_tenants_report_is_built_then_it_counts_only_its_agents_and_alerts() {
    // GIVEN the global tenant with one agent and an alert, and another tenant
    // with two agents and two alerts
    let store = memory_store();
    let other = store.create_tenant("Other", 1).expect("create").expect("a free name");
    add_agent_in(store.as_ref(), GLOBAL_TENANT_ID, "global-1");
    add_agent_in(store.as_ref(), other, "other-1");
    add_agent_in(store.as_ref(), other, "other-2");
    add_alert(store.as_ref(), "global-1", "red", 1000);
    add_alert(store.as_ref(), "other-1", "amber", 2000);
    add_alert(store.as_ref(), "other-2", "yellow", 3000);

    // WHEN each tenant's report is built
    let global = build_report_json(store.as_ref(), GLOBAL_TENANT_ID, 10_000).expect("report");
    let other_report = build_report_json(store.as_ref(), other, 10_000).expect("report");

    // THEN each counts only its own agents and alerts
    assert_eq!(global["agents"]["total"], 1);
    assert_eq!(global["alerts"]["total"], 1);
    assert_eq!(global["alerts"]["red"], 1);
    assert_eq!(global["top_agents_by_alert_age"][0]["agent_id"], "global-1");
    assert_eq!(other_report["agents"]["total"], 2);
    assert_eq!(other_report["alerts"]["total"], 2);
    assert_eq!(other_report["alerts"]["red"], 0);
    let ids: Vec<&str> = other_report["top_agents_by_alert_age"]
        .as_array()
        .expect("an array")
        .iter()
        .map(|entry| entry["agent_id"].as_str().expect("a string"))
        .collect();
    assert_eq!(ids, ["other-1", "other-2"]);
}

#[test]
fn given_two_tenants_with_their_own_report_settings_when_each_is_read_then_each_has_its_own() {
    // GIVEN the global tenant on a weekly schedule with a webhook, and another
    // tenant with no report settings
    let store = memory_store();
    let other = store.create_tenant("Other", 1).expect("create").expect("a free name");
    store
        .set_tenant_settings(
            GLOBAL_TENANT_ID,
            &[
                ("reports.schedule", "weekly"),
                ("reports.hour", "17"),
                ("reports.webhook_url", "http://hooks.example.net/digest"),
                ("reports.last_sent_ms", "5000"),
            ],
        )
        .expect("set");

    // WHEN each tenant's schedule, last-sent time and notification are read
    // THEN the global tenant has its own, and the other tenant the defaults and nothing to send
    assert_eq!(
        load_report_schedule(store.as_ref(), GLOBAL_TENANT_ID).expect("schedule"),
        ReportSchedule {
            weekly: true,
            hour: 17,
            day_of_week: 1
        }
    );
    assert_eq!(
        load_report_schedule(store.as_ref(), other).expect("schedule"),
        ReportSchedule::default()
    );
    assert_eq!(
        load_report_last_sent_ms(store.as_ref(), GLOBAL_TENANT_ID).expect("last sent"),
        5000
    );
    assert_eq!(load_report_last_sent_ms(store.as_ref(), other).expect("last sent"), 0);
    let notification = build_report_notification(store.as_ref(), GLOBAL_TENANT_ID, 1000)
        .expect("build")
        .expect("a notification");
    assert_eq!(notification.tenant_id, GLOBAL_TENANT_ID);
    assert!(
        build_report_notification(store.as_ref(), other, 1000)
            .expect("build")
            .is_none()
    );
}
