//! The words of the logged-in users indicator: who is on a host, from where,
//! as an alert or a status-history row says it. The text comes from an agent,
//! so names are cut and stripped of control characters, and long lists end in
//! "and N more".

use thewatcher::collector_config::LoginMonitorConfig;
use thewatcher::metrics::{LoginMetrics, LoginSession};
use thewatcher::text_safety::sanitize_log_text;

use crate::status_engine::IndicatorStatus;

/// Users one message names, and sessions it lists for each of them.
const MAX_USERS_NAMED: usize = 10;
const MAX_SESSIONS_NAMED: usize = 3;

/// The status for this many logged-in users: that of the most severe limit
/// reached, where a limit of 0 is off.
pub fn classify(users: usize, config: &LoginMonitorConfig) -> IndicatorStatus {
    let reached = |limit: i32| limit > 0 && usize::try_from(limit).is_ok_and(|limit| users >= limit);
    if reached(config.critical_users) {
        IndicatorStatus::Red
    } else if reached(config.degraded_users) {
        IndicatorStatus::Amber
    } else if reached(config.warning_users) {
        IndicatorStatus::Yellow
    } else {
        IndicatorStatus::Green
    }
}

/// `items`, at most `max` of them, joined by commas, and how many were left out.
fn joined(items: &[String], max: usize) -> String {
    let mut text = items.iter().take(max).cloned().collect::<Vec<_>>().join(", ");
    if items.len() > max {
        text.push_str(&format!(" and {} more", items.len() - max));
    }
    text
}

/// "pts/0 from 10.0.0.5", "tty2", "from 10.0.0.5"; empty when neither is known.
fn place(session: &LoginSession) -> String {
    let terminal = sanitize_log_text(&session.terminal);
    let remote = sanitize_log_text(&session.remote_host);
    match (terminal.is_empty(), remote.is_empty()) {
        (_, true) => terminal,
        (true, false) => format!("from {remote}"),
        (false, false) => format!("{terminal} from {remote}"),
    }
}

/// "alice (pts/0 from 10.0.0.5, tty2)", or just the name.
fn user_and_places(logins: &LoginMetrics, user: &str) -> String {
    let places: Vec<String> = logins
        .sessions
        .iter()
        .filter(|session| session.username == user)
        .map(place)
        .filter(|place| !place.is_empty())
        .collect();
    let name = sanitize_log_text(user);
    if places.is_empty() {
        name
    } else {
        format!("{name} ({})", joined(&places, MAX_SESSIONS_NAMED))
    }
}

fn users_logged_in(count: usize) -> String {
    match count {
        0 => "no one is logged in".to_string(),
        1 => "1 user logged in".to_string(),
        count => format!("{count} users logged in"),
    }
}

/// "2 users logged in: alice (pts/0 from 10.0.0.5), bob (tty2)".
pub fn describe(logins: &LoginMetrics) -> String {
    let users = logins.users();
    if users.is_empty() {
        return users_logged_in(0);
    }
    let named: Vec<String> = users.iter().map(|user| user_and_places(logins, user)).collect();
    format!("{}: {}", users_logged_in(users.len()), joined(&named, MAX_USERS_NAMED))
}

/// "bob (tty2) logged in; 2 users logged in: alice, bob".
pub fn describe_new(logins: &LoginMetrics, new_users: &[&str]) -> String {
    let new: Vec<String> = new_users.iter().map(|user| user_and_places(logins, user)).collect();
    let users: Vec<String> = logins.users().into_iter().map(sanitize_log_text).collect();
    format!(
        "{} logged in; {}: {}",
        joined(&new, MAX_USERS_NAMED),
        users_logged_in(users.len()),
        joined(&users, MAX_USERS_NAMED)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session(username: &str, terminal: &str, remote_host: &str) -> LoginSession {
        LoginSession {
            username: username.to_string(),
            terminal: terminal.to_string(),
            remote_host: remote_host.to_string(),
            login_time_ms: 0,
        }
    }

    fn logins(sessions: Vec<LoginSession>) -> LoginMetrics {
        LoginMetrics {
            available: true,
            sessions,
        }
    }

    #[test]
    fn given_the_default_limits_when_users_are_counted_then_no_one_is_green_and_anyone_is_red() {
        // GIVEN the default login monitor
        let config = LoginMonitorConfig::default();

        // WHEN counts are classified
        // THEN none is green and one or more is red
        assert_eq!(classify(0, &config), IndicatorStatus::Green);
        assert_eq!(classify(1, &config), IndicatorStatus::Red);
        assert_eq!(classify(7, &config), IndicatorStatus::Red);
    }

    #[test]
    fn given_every_limit_set_when_users_are_counted_then_the_most_severe_limit_reached_decides() {
        // GIVEN limits of 1, 3 and 5 users
        let config = LoginMonitorConfig {
            warning_users: 1,
            degraded_users: 3,
            critical_users: 5,
            ..LoginMonitorConfig::default()
        };

        // WHEN counts are classified
        let statuses = [0, 1, 2, 3, 4, 5].map(|users| classify(users, &config));

        // THEN each limit starts its status
        use IndicatorStatus::{Amber, Green, Red, Yellow};
        assert_eq!(statuses, [Green, Yellow, Yellow, Amber, Amber, Red]);
    }

    #[test]
    fn given_every_limit_off_when_users_are_logged_in_then_the_status_is_green() {
        // GIVEN a monitor with every limit at 0
        let config = LoginMonitorConfig {
            critical_users: 0,
            ..LoginMonitorConfig::default()
        };

        // WHEN users are counted
        // THEN nothing raises it
        assert_eq!(classify(9, &config), IndicatorStatus::Green);
    }

    #[test]
    fn given_sessions_when_described_then_each_user_is_named_once_with_every_place() {
        // GIVEN one user on two terminals and another at the console
        let logins = logins(vec![
            session("bob", "tty2", ""),
            session("alice", "pts/0", "192.0.2.5"),
            session("alice", "", "192.0.2.6"),
        ]);

        // WHEN described
        // THEN the count is of users and each place is named
        assert_eq!(
            describe(&logins),
            "2 users logged in: alice (pts/0 from 192.0.2.5, from 192.0.2.6), bob (tty2)"
        );
        assert_eq!(
            describe_new(&logins, &["bob"]),
            "bob (tty2) logged in; 2 users logged in: alice, bob"
        );
    }

    #[test]
    fn given_no_sessions_when_described_then_no_one_is_logged_in() {
        // GIVEN no sessions
        // WHEN described
        // THEN it says so
        assert_eq!(describe(&logins(Vec::new())), "no one is logged in");
    }

    #[test]
    fn given_many_users_and_hostile_names_when_described_then_the_text_is_bounded_and_on_one_line() {
        // GIVEN a hundred users, the first with a line break and a very long name
        let mut sessions = vec![session(&format!("\nforged {}", "x".repeat(5000)), "", "")];
        sessions.extend((1..100).map(|n| session(&format!("user{n:03}"), "", "")));

        // WHEN described
        let text = describe(&logins(sessions));

        // THEN ten are named, the rest counted, and no control character is left
        assert!(text.starts_with("100 users logged in: ?forged x"), "{text}");
        assert!(text.ends_with("user009 and 90 more"), "{text}");
        assert!(text.len() < 400, "{} bytes", text.len());
        assert!(!text.contains('\n'));
    }
}
