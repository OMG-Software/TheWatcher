//! Fixtures for the alert, settings, silence, view and runbook route tests
//! (the `AccessWorld` of `server_tests/api_access_test.cpp` and the helpers of
//! `server_tests/api_validation_test.cpp`), built on [`ApiFixture`].

use serde_json::Value;
use thewatcher_server::store::{AgentRecord, AlertRecord, Store, ViewRecord};

use super::api::{ApiFixture, now_ms};

/// A world with two groups, one user per interesting role and a few agents.
pub struct AccessWorld {
    pub fx: ApiFixture,
    pub group_a: i64,
    pub group_b: i64,
}

impl Default for AccessWorld {
    fn default() -> Self {
        Self::new()
    }
}

impl AccessWorld {
    pub fn new() -> Self {
        let fx = ApiFixture::new();
        let group_a = fx.add_group("Group A");
        let group_b = fx.add_group("Group B");
        fx.add_user("admin", "global_admin", &[]);
        fx.add_user("global_viewer", "global_viewer", &[]);
        fx.add_user("g_op", "global_operator", &[]);
        fx.add_user("a_admin", "group_admin", &[group_a]);
        fx.add_user("a_op", "group_operator", &[group_a]);
        fx.add_user("a_viewer", "group_viewer", &[group_a]);
        fx.add_user("b_op", "group_operator", &[group_b]);
        fx.add_agent("agent-a", true, &[group_a]);
        fx.add_agent("agent-b", true, &[group_b]);
        Self { fx, group_a, group_b }
    }

    pub fn store(&self) -> &dyn Store {
        self.fx.store.as_ref()
    }

    /// Stores a view straight in the database, bypassing the API.
    pub fn add_view(&self, name: &str, owner: &str, group_id: i64, is_public: bool, agent_ids: &[&str]) -> i64 {
        let owner_user_id = self
            .store()
            .get_user_by_username(owner)
            .expect("read the owner")
            .expect("the owner exists")
            .user_id;
        self.store()
            .create_view(&ViewRecord {
                name: name.to_string(),
                owner_user_id,
                group_id,
                is_public,
                agent_ids: agent_ids.iter().map(ToString::to_string).collect(),
                created_at: now_ms(),
                ..ViewRecord::default()
            })
            .expect("create view")
    }
}

/// The sorted `name` of every view in a list response.
pub fn view_names(views: &Value) -> Vec<String> {
    let mut names: Vec<String> = views
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|view| view["name"].as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
}

/// An approved, connected agent.
pub fn approved_agent(agent_id: &str) -> AgentRecord {
    AgentRecord {
        agent_id: agent_id.to_string(),
        hostname: format!("{agent_id}-host"),
        platform: "linux".to_string(),
        curve_public_key_z85: format!("{agent_id}-key"),
        approved: true,
        connected: true,
        ..AgentRecord::default()
    }
}

/// Stores an open red cpu alert and returns its id.
pub fn add_alert(store: &dyn Store, agent_id: &str, created_at: i64) -> i64 {
    store
        .insert_alert(&AlertRecord {
            agent_id: agent_id.to_string(),
            indicator: "cpu".to_string(),
            old_status: "green".to_string(),
            new_status: "red".to_string(),
            message: "cpu red".to_string(),
            created_at,
            ..AlertRecord::default()
        })
        .expect("insert alert")
}

/// Sends `method` to `path` as `as_user` with a raw body and Content-Type;
/// the status (0: no answer).
pub fn send_raw(fx: &ApiFixture, method: &str, path: &str, as_user: &str, content_type: &str, body: &str) -> u16 {
    let cookie = format!("tw_session=token-{as_user}");
    let headers = [("Cookie", cookie.as_str())];
    fx.client
        .send(method, path, &headers, Some((content_type, body.as_bytes())))
        .map_or(0, |reply| reply.status)
}
