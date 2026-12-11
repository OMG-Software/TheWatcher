//! The login rate limiter (`LoginReservation` and
//! `ApiServer::reserve_login_attempt` of `server/api.cpp`).

use std::collections::HashMap;
use std::net::Ipv6Addr;

use super::proxy::parse_ip;
use super::{Api, locked};

const MAX_FAILURES: i32 = 5;
const MAX_IP_FAILURES: i32 = 10;
const MAX_ACCOUNT_FAILURES: i32 = 50;

/// Why a credential check was refused by the throttle (HTTP 429).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThrottleDenial {
    pub message: &'static str,
    /// Seconds, for the Retry-After header.
    pub retry_after: &'static str,
}

/// The source a credential check is counted against: the client's IPv4
/// address, or the /64 network of its IPv6 address. A /64 is what one site or
/// host is given, and any address in it can be used (privacy addresses rotate
/// on their own), so one key per IPv6 address would give one client 2^64
/// budgets and leave only the account-wide ceiling, which locks out the real
/// user. A client that is not an address (`unknown`) is a key of its own.
pub fn throttle_source(client: &str) -> String {
    match parse_ip(client) {
        Some(ip) if !ip.is_v4 => {
            let mut network = ip.bytes;
            network[8..].fill(0);
            format!("{}/64", Ipv6Addr::from(network))
        }
        _ => client.to_string(),
    }
}

/// RAII hold on one login attempt's slot in the three throttle counters.
/// Its keys are the login's key ([`crate::access::login_key`]), the source
/// ([`throttle_source`] of the client) and the pair of the two.
/// `arm` is called once the slot was counted (under the login lock). Dropping
/// gives the slot back unless `keep` recorded a genuine credential failure, so
/// a success or an error never consumes a slot and never touches other
/// in-flight attempts' slots.
pub struct LoginReservation<'a> {
    api: &'a Api,
    pair_key: String,
    username: String,
    source: String,
    armed: bool,
    pair_window: i64,
    account_window: i64,
    ip_window: i64,
}

impl<'a> LoginReservation<'a> {
    /// A reservation for the login whose key is `username`, signing in from
    /// the client address `client`.
    pub fn new(api: &'a Api, username: &str, client: &str) -> Self {
        let source = throttle_source(client);
        Self {
            api,
            pair_key: format!("{source}|{username}"),
            username: username.to_string(),
            source,
            armed: false,
            pair_window: 0,
            account_window: 0,
            ip_window: 0,
        }
    }

    /// Records the window each counter entry belonged to when this attempt was
    /// counted. `release` then touches an entry only while it is still that
    /// window's entry: pruning may have dropped it and a newer attempt
    /// recreated the key, and that newer slot must not be decremented.
    fn arm(&mut self, pair_window: i64, account_window: i64, ip_window: i64) {
        self.armed = true;
        self.pair_window = pair_window;
        self.account_window = account_window;
        self.ip_window = ip_window;
    }

    /// The attempt was a genuine credential failure: its slot stays counted.
    pub fn keep(&mut self) {
        self.armed = false;
    }

    /// Gives this attempt's slot back in all three counters (erasing an entry
    /// that reaches zero). Does nothing when not armed or already released.
    pub fn release(&mut self) {
        if !self.armed {
            return;
        }
        self.armed = false;
        let mut state = locked(&self.api.login);
        // Touches an entry only while it is still the window this attempt was
        // counted in (window_start identifies the window: a key can only be
        // recreated after its old window expired, so the values never repeat).
        let give_back = |map: &mut HashMap<String, (i32, i64)>, key: &str, window: i64| {
            let Some(entry) = map.get_mut(key) else { return };
            if entry.1 != window {
                return;
            }
            entry.0 -= 1;
            if entry.0 <= 0 {
                map.remove(key);
            }
        };
        give_back(&mut state.failures, &self.pair_key, self.pair_window);
        give_back(&mut state.account_failures, &self.username, self.account_window);
        give_back(&mut state.ip_failures, &self.source, self.ip_window);
    }
}

impl Drop for LoginReservation<'_> {
    fn drop(&mut self) {
        self.release();
    }
}

impl Api {
    /// Admits one credential check or refuses it, in ONE critical section
    /// (#154): the limit check and the up-front count of the attempt cannot be
    /// split by a concurrent request. Used by login and by the
    /// current-password check of a self-service password change (#145), which
    /// must share the same keys so a stolen session cannot guess the password
    /// more cheaply than a login can. On admission the slot is armed on
    /// `reservation`, which gives it back unless the caller `keep`s it as a
    /// genuine credential failure.
    pub fn reserve_login_attempt(&self, reservation: &mut LoginReservation<'_>, now: i64) -> Option<ThrottleDenial> {
        let pair_key = reservation.pair_key.as_str();
        let username = reservation.username.as_str();
        let source = reservation.source.as_str();
        let mut state = locked(&self.login);

        // Prune expired windows: an entry whose window has elapsed is removed,
        // which also implements the fixed-window reset.
        let prune = |map: &mut HashMap<String, (i32, i64)>, window_ms: i64| {
            map.retain(|_, entry| now.saturating_sub(entry.1) < window_ms);
        };
        prune(&mut state.failures, self.login_lockout_ms);
        prune(&mut state.account_failures, self.login_lockout_ms);
        prune(&mut state.ip_failures, self.login_ip_window_ms);

        let count_of = |map: &HashMap<String, (i32, i64)>, key: &str| map.get(key).map_or(0, |entry| entry.0);

        if count_of(&state.failures, pair_key) >= MAX_FAILURES {
            return Some(ThrottleDenial {
                message: "too many failed login attempts; try again later",
                retry_after: "900",
            });
        }
        // SEC-12: throttle by source IP across all usernames so a single host
        // cannot spray many accounts (or lock them out).
        if count_of(&state.ip_failures, source) >= MAX_IP_FAILURES {
            return Some(ThrottleDenial {
                message: "too many login attempts from this address; try again later",
                retry_after: "60",
            });
        }
        if count_of(&state.account_failures, username) >= MAX_ACCOUNT_FAILURES {
            return Some(ThrottleDenial {
                message: "too many failed login attempts; try again later",
                retry_after: "900",
            });
        }

        // Reserve this attempt; the guard gives the slot back unless the
        // attempt ends as a genuine credential failure.
        let reserve = |map: &mut HashMap<String, (i32, i64)>, key: &str| {
            let entry = map.entry(key.to_string()).or_insert((0, 0));
            if entry.0 == 0 {
                entry.1 = now;
            }
            entry.0 += 1;
            entry.1
        };
        let pair_window = reserve(&mut state.failures, pair_key);
        let account_window = reserve(&mut state.account_failures, username);
        let ip_window = reserve(&mut state.ip_failures, source);
        reservation.arm(pair_window, account_window, ip_window);
        None
    }
}
