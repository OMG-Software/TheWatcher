//! StatusEngine: the logged-in users indicator and the alerts that name who
//! logged in.

mod support;

use std::sync::Arc;

use support::engine::{configure_agent, insert_approved_agent, insert_metrics, memory_store, metrics_with_cpu};
use support::faulty_sqlite::FaultySqlite;
use thewatcher::collector_config::LoginMonitorConfig;
use thewatcher::metrics::{LoginMetrics, LoginSession, SystemMetrics};
use thewatcher_server::status_engine::StatusEngine;
use thewatcher_server::store::{AlertRecord, Store};

const AGENT: &str = "agent-logins";

struct Harness {
    store: Arc<dyn Store>,
    engine: StatusEngine,
    now: i64,
}

impl Harness {
    fn new() -> Self {
        let store = memory_store();
        insert_approved_agent(store.as_ref(), AGENT);
        let engine = StatusEngine::new(Arc::clone(&store));
        Self { store, engine, now: 0 }
    }

    fn configured(logins: LoginMonitorConfig) -> Self {
        let h = Self::new();
        h.configure(logins);
        h
    }

    fn configure(&self, logins: LoginMonitorConfig) {
        configure_agent(self.store.as_ref(), AGENT, |config| config.logins = logins);
    }

    /// Stores and evaluates one snapshot, as the server does, a second after the last.
    fn record(&mut self, metrics: &SystemMetrics) {
        self.now += 1000;
        insert_metrics(self.store.as_ref(), AGENT, self.now, metrics);
        self.engine
            .evaluate_metrics(AGENT, metrics, self.now)
            .expect("evaluate");
    }

    fn status(&self) -> Option<String> {
        self.store
            .latest_status_for_indicator(AGENT, "logins")
            .expect("status")
            .map(|row| row.new_status)
    }

    /// The login alerts' messages, oldest first.
    fn alerts(&self) -> Vec<String> {
        login_messages(self.store.as_ref())
    }
}

fn login_messages(store: &dyn Store) -> Vec<String> {
    let mut alerts: Vec<AlertRecord> = store.list_alerts(false).expect("alerts");
    alerts.retain(|alert| alert.indicator == "logins");
    alerts.sort_by_key(|alert| alert.alert_id);
    alerts.into_iter().map(|alert| alert.message).collect()
}

/// A snapshot with one session per user, from 192.0.2.1.
fn logged_in(users: &[&str]) -> SystemMetrics {
    SystemMetrics {
        logins: LoginMetrics {
            available: true,
            sessions: users
                .iter()
                .map(|user| LoginSession {
                    username: (*user).to_string(),
                    terminal: "pts/0".to_string(),
                    remote_host: "192.0.2.1".to_string(),
                    login_time_ms: 0,
                })
                .collect(),
        },
        ..metrics_with_cpu(10.0)
    }
}

#[test]
fn given_the_default_configuration_when_someone_logs_in_and_out_then_the_light_goes_red_and_green_and_the_alert_names_them()
 {
    // GIVEN a host no one is logged in to
    let mut h = Harness::new();
    h.record(&logged_in(&[]));
    assert_eq!(h.status().as_deref(), Some("green"));

    // WHEN alice logs in
    h.record(&logged_in(&["alice"]));

    // THEN the light is red and the alert says who and from where
    assert_eq!(h.status().as_deref(), Some("red"));
    assert_eq!(h.alerts(), ["1 user logged in: alice (pts/0 from 192.0.2.1)"]);

    // AND WHEN alice stays and then logs out
    h.record(&logged_in(&["alice"]));
    h.record(&logged_in(&[]));

    // THEN the light is green again and nothing more was raised
    assert_eq!(h.status().as_deref(), Some("green"));
    assert_eq!(h.alerts().len(), 1);
}

#[test]
fn given_a_red_light_when_another_user_logs_in_then_an_alert_of_its_own_names_them() {
    // GIVEN a host alice is logged in to
    let mut h = Harness::new();
    h.record(&logged_in(&["alice"]));

    // WHEN bob logs in, and both stay
    h.record(&logged_in(&["alice", "bob"]));
    h.record(&logged_in(&["alice", "bob"]));

    // THEN one more alert names bob
    let alerts = h.alerts();
    assert_eq!(alerts.len(), 2);
    assert_eq!(
        alerts[1],
        "bob (pts/0 from 192.0.2.1) logged in; 2 users logged in: alice, bob"
    );
}

#[test]
fn given_a_restarted_server_when_the_next_snapshot_arrives_then_only_users_who_came_since_are_new() {
    // GIVEN a red host whose engine is new, as after a restart
    let mut h = Harness::new();
    h.record(&logged_in(&["alice"]));
    h.engine = StatusEngine::new(Arc::clone(&h.store));

    // WHEN alice is still there
    h.record(&logged_in(&["alice"]));

    // THEN no alert repeats her
    assert_eq!(h.alerts().len(), 1);

    // AND WHEN the server restarts again and bob came meanwhile
    h.engine = StatusEngine::new(Arc::clone(&h.store));
    h.record(&logged_in(&["alice", "bob"]));

    // THEN bob is announced
    assert_eq!(h.alerts().len(), 2);
    assert!(h.alerts()[1].starts_with("bob "));
}

#[test]
fn given_three_readings_required_when_logins_are_short_then_only_those_that_last_alert() {
    // GIVEN a monitor that wants three readings
    let mut h = Harness::configured(LoginMonitorConfig {
        readings: 3,
        ..LoginMonitorConfig::default()
    });
    h.record(&logged_in(&[]));

    // WHEN alice logs in for two readings only
    h.record(&logged_in(&["alice"]));
    h.record(&logged_in(&["alice"]));
    h.record(&logged_in(&[]));

    // THEN nothing is raised
    assert_eq!(h.status().as_deref(), Some("green"));
    assert!(h.alerts().is_empty());

    // AND WHEN she stays, bob passes by for one reading and carol stays
    for users in [
        &["alice"][..],
        &["alice"],
        &["alice"],
        &["alice", "bob"],
        &["alice", "carol"],
        &["alice", "carol"],
        &["alice", "carol"],
        &["alice", "carol"],
    ] {
        h.record(&logged_in(users));
    }

    // THEN alice and carol are announced, once each
    let alerts = h.alerts();
    assert_eq!(alerts.len(), 2, "{alerts:?}");
    assert!(alerts[0].contains("alice"));
    assert!(alerts[1].starts_with("carol "));
}

#[test]
fn given_limits_for_each_status_when_users_are_added_then_the_light_steps_up() {
    // GIVEN limits of 1, 2 and 3 users
    let mut h = Harness::configured(LoginMonitorConfig {
        warning_users: 1,
        degraded_users: 2,
        critical_users: 3,
        ..LoginMonitorConfig::default()
    });

    // WHEN one user after another logs in
    let mut seen = Vec::new();
    for users in [&["a"][..], &["a", "b"], &["a", "b", "c"]] {
        h.record(&logged_in(users));
        seen.extend(h.status());
    }

    // THEN each step has its status and one alert
    assert_eq!(seen, ["yellow", "amber", "red"]);
    assert_eq!(h.alerts().len(), 3);
}

#[test]
fn given_a_limit_not_reached_when_someone_logs_in_then_the_light_stays_green_without_an_alert() {
    // GIVEN a monitor that is red from two users
    let mut h = Harness::configured(LoginMonitorConfig {
        critical_users: 2,
        ..LoginMonitorConfig::default()
    });

    // WHEN one user logs in
    h.record(&logged_in(&["alice"]));

    // THEN that is allowed
    assert_eq!(h.status().as_deref(), Some("green"));
    assert!(h.alerts().is_empty());
}

#[test]
fn given_a_monitor_turned_off_when_someone_logs_in_then_nothing_is_recorded() {
    // GIVEN the monitor turned off
    let mut h = Harness::configured(LoginMonitorConfig {
        enabled: false,
        ..LoginMonitorConfig::default()
    });

    // WHEN alice logs in
    h.record(&logged_in(&["alice"]));

    // THEN there is no status and no alert
    assert_eq!(h.status(), None);
    assert!(h.alerts().is_empty());
}

#[test]
fn given_an_agent_that_cannot_tell_who_is_logged_in_when_evaluated_then_the_light_is_grey_only_if_it_was_on() {
    // GIVEN an agent that never reported logins
    let mut h = Harness::new();
    h.record(&metrics_with_cpu(10.0));

    // WHEN that is evaluated
    // THEN there is no login status
    assert_eq!(h.status(), None);

    // AND WHEN it reports alice, loses track of logins, and finds her again
    h.record(&logged_in(&["alice"]));
    h.record(&metrics_with_cpu(10.0));
    let while_unknown = h.status();
    h.record(&logged_in(&["alice"]));

    // THEN the light was grey in between
    assert_eq!(while_unknown.as_deref(), Some("grey"));
    assert_eq!(h.status().as_deref(), Some("red"));
}

#[test]
fn given_alert_storage_failing_when_a_second_user_logs_in_then_the_next_reading_raises_the_alert() {
    // GIVEN a red host on a database that refuses new alerts
    let faulty = FaultySqlite::new();
    insert_approved_agent(faulty.store.as_ref(), AGENT);
    let mut engine = StatusEngine::new(Arc::clone(&faulty.store));
    engine
        .evaluate_metrics(AGENT, &logged_in(&["alice"]), 1000)
        .expect("evaluate");
    faulty.fail("INSERT", "alerts");

    // WHEN bob logs in while his alert cannot be stored, and stays
    let failed = engine.evaluate_metrics(AGENT, &logged_in(&["alice", "bob"]), 2000);
    faulty.repair();
    engine
        .evaluate_metrics(AGENT, &logged_in(&["alice", "bob"]), 3000)
        .expect("evaluate");

    // THEN he is announced once the database works again
    assert!(failed.is_err());
    let alerts = login_messages(faulty.store.as_ref());
    assert_eq!(alerts.len(), 2);
    assert!(alerts[1].starts_with("bob "));
}

fn asking_for(readings: i32) -> LoginMonitorConfig {
    LoginMonitorConfig {
        readings,
        ..LoginMonitorConfig::default()
    }
}

#[test]
fn given_three_readings_required_when_different_users_take_turns_then_no_login_lasted_and_the_light_stays_green() {
    // GIVEN a monitor that wants three readings
    let mut h = Harness::configured(asking_for(3));

    // WHEN someone is always logged in, but never the same user for long
    for user in ["alice", "bob", "carol", "dave"] {
        h.record(&logged_in(&[user]));
    }

    // THEN nothing is raised
    assert_eq!(h.status().as_deref(), Some("green"));
    assert!(h.alerts().is_empty());
}

#[test]
fn given_a_known_user_when_more_readings_are_asked_for_then_they_are_not_announced_again() {
    // GIVEN a red host alice is logged in to
    let mut h = Harness::new();
    h.record(&logged_in(&["alice"]));

    // WHEN the monitor is changed to ask for three readings, and she stays
    h.configure(asking_for(3));
    for _ in 0..4 {
        h.record(&logged_in(&["alice"]));
    }

    // THEN the light stays red and her one alert is the only one
    assert_eq!(h.status().as_deref(), Some("red"));
    assert_eq!(h.alerts().len(), 1);
}

#[test]
fn given_a_login_still_being_counted_when_the_server_restarts_then_the_count_goes_on() {
    // GIVEN a red host, a monitor that wants three readings, and bob there for two
    let mut h = Harness::configured(asking_for(3));
    for _ in 0..3 {
        h.record(&logged_in(&["alice"]));
    }
    h.record(&logged_in(&["alice", "bob"]));
    h.record(&logged_in(&["alice", "bob"]));
    assert_eq!(h.alerts().len(), 1);

    // WHEN the server restarts and both stay
    h.engine = StatusEngine::new(Arc::clone(&h.store));
    h.record(&logged_in(&["alice", "bob"]));
    h.record(&logged_in(&["alice", "bob"]));

    // THEN bob is announced at his third reading, and alice is not repeated
    let alerts = h.alerts();
    assert_eq!(alerts.len(), 2, "{alerts:?}");
    assert!(alerts[1].starts_with("bob "));
}

#[test]
fn given_a_monitor_turned_off_and_on_again_when_a_new_user_logs_in_then_the_old_count_is_not_used() {
    // GIVEN a monitor that wants three readings, turned off after alice was there for two
    for restarted in [false, true] {
        let mut h = Harness::configured(asking_for(3));
        h.record(&logged_in(&["alice"]));
        h.record(&logged_in(&["alice"]));
        h.configure(LoginMonitorConfig {
            enabled: false,
            ..asking_for(3)
        });
        // AND she stays logged in all the while
        for _ in 0..4 {
            h.record(&logged_in(&["alice"]));
        }

        // WHEN it is turned on, by a server that may have been restarted
        h.configure(asking_for(3));
        if restarted {
            h.engine = StatusEngine::new(Arc::clone(&h.store));
        }
        h.record(&logged_in(&["alice"]));
        h.record(&logged_in(&["alice"]));

        // THEN she was there for two readings, not for all of them
        assert_eq!(h.status().as_deref(), Some("green"));
        assert!(h.alerts().is_empty());

        // AND the third one counts
        h.record(&logged_in(&["alice"]));
        assert_eq!(h.status().as_deref(), Some("red"));
        assert_eq!(h.alerts().len(), 1);
    }
}

#[test]
fn given_a_new_users_alert_that_could_not_be_stored_when_the_server_restarts_then_the_next_reading_raises_it() {
    // GIVEN a red host, and bob logging in while the database refuses new alerts
    let faulty = FaultySqlite::new();
    let store = Arc::clone(&faulty.store);
    insert_approved_agent(store.as_ref(), AGENT);
    let record = |engine: &mut StatusEngine, users: &[&str], now| {
        let metrics = logged_in(users);
        insert_metrics(store.as_ref(), AGENT, now, &metrics);
        engine.evaluate_metrics(AGENT, &metrics, now)
    };
    let mut engine = StatusEngine::new(Arc::clone(&store));
    record(&mut engine, &["alice"], 1000).expect("evaluate");
    faulty.fail("INSERT", "alerts");
    let failed = record(&mut engine, &["alice", "bob"], 2000);
    faulty.repair();

    // WHEN the server restarts before the next reading, and once more after it
    for now in [3000, 4000] {
        record(&mut StatusEngine::new(Arc::clone(&store)), &["alice", "bob"], now).expect("evaluate");
    }

    // THEN bob is announced, once, and alice is not repeated
    assert!(failed.is_err());
    let alerts = login_messages(store.as_ref());
    assert_eq!(alerts.len(), 2, "{alerts:?}");
    assert!(alerts[1].starts_with("bob "));
}

#[test]
fn given_stored_logins_that_cannot_be_read_when_a_reading_arrives_then_it_is_evaluated_all_the_same() {
    // GIVEN a pending status that is not what the engine writes
    let mut h = Harness::new();
    for state in ["red", r#"{"alice":{"readings":"many"}}"#] {
        h.store
            .set_pending_status(AGENT, "logins", state, 0)
            .expect("set the state");
        h.engine = StatusEngine::new(Arc::clone(&h.store));

        // WHEN alice is logged in
        h.record(&logged_in(&["alice"]));

        // THEN the light is red
        assert_eq!(h.status().as_deref(), Some("red"), "{state}");
    }
}

#[test]
fn given_a_restarted_server_when_a_new_users_alert_cannot_be_stored_then_the_next_reading_raises_it() {
    // GIVEN a red host, a restarted server and a database that refuses new alerts
    let faulty = FaultySqlite::new();
    let store = Arc::clone(&faulty.store);
    insert_approved_agent(store.as_ref(), AGENT);
    let record = |engine: &mut StatusEngine, users: &[&str], now| {
        let metrics = logged_in(users);
        insert_metrics(store.as_ref(), AGENT, now, &metrics);
        engine.evaluate_metrics(AGENT, &metrics, now)
    };
    record(&mut StatusEngine::new(Arc::clone(&store)), &["alice"], 1000).expect("evaluate");
    let mut engine = StatusEngine::new(Arc::clone(&store));
    faulty.fail("INSERT", "alerts");

    // WHEN bob is there from the first snapshot on, which is stored before it is evaluated
    let failed = record(&mut engine, &["alice", "bob"], 2000);
    faulty.repair();
    record(&mut engine, &["alice", "bob"], 3000).expect("evaluate");
    record(&mut engine, &["alice", "bob"], 4000).expect("evaluate");

    // THEN he is announced once
    assert!(failed.is_err());
    let alerts = login_messages(store.as_ref());
    assert_eq!(alerts.len(), 2, "{alerts:?}");
    assert!(alerts[1].starts_with("bob "));
}
